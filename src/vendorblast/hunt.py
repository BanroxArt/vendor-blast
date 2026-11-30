"""Hunt downstream audit logs for use of the credentials a breached vendor held.

The logs that matter are not the vendor's. They are the email platform's API log, the CRM's
audit trail, the push service's request log: the services the vendor's keys open. Four facts
from the incident give clean cut-offs:

- compromise_start: before it, every call is the vendor doing its job (the baseline);
- vendor_dark: the vendor says it stopped all of its services. After that (plus a grace for a
  phased shutdown), a call with the vendor's key is not the vendor;
- revoked_at, per credential: after it plus a propagation grace, a successful call means the
  revocation did not take, and a denied call means someone still holds the key;
- the vendor's declared egress ranges: a call from anywhere else is not the vendor.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo

from .blast import _in_scope
from .codes import CODES, bump
from .model import Credential, Finding, Incident, Inventory, IPAddress, IPNetwork, LogEvent

_WRITE_ACTION = re.compile(
    r"(?i)(^|[^a-z])(send|create|update|delete|remove|write|put|post|patch|import|upload|"
    r"export|download|bulk|campaign|webhook|rotate|grant|invite)($|[^a-z])"
)


def action_kind(action: str) -> str:
    """ "write" for anything that changes state, sends, or moves data out; "read" otherwise."""
    return "write" if _WRITE_ACTION.search(action) else "read"


def poisson_sf(k: int, lam: float) -> float:
    """P[X >= k] for X ~ Poisson(lam), summed in log space so large k does not underflow early."""
    if k <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    if k <= lam:
        # Tail is large; one minus the lower sum is accurate enough here.
        lower = 0.0
        term = math.exp(-lam)
        for j in range(k):
            lower += term
            term *= lam / (j + 1)
        return max(0.0, min(1.0, 1.0 - lower))
    log_term = -lam + k * math.log(lam) - math.lgamma(k + 1)
    total = 0.0
    j = k
    while True:
        t = math.exp(log_term)
        total += t
        j += 1
        log_term += math.log(lam) - math.log(j)
        if t < total * 1e-17 or j - k > 100_000:
            break
    return min(1.0, total)


@dataclass
class _Agg:
    code: str
    cred: str
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    sources: Counter[str] = field(default_factory=Counter)
    actions: Counter[str] = field(default_factory=Counter)
    lines: list[int] = field(default_factory=list)
    records: int = 0
    escalate: bool = False

    def add(self, ev: LogEvent) -> None:
        self.count += 1
        self.first = ev.ts if self.first is None or ev.ts < self.first else self.first
        self.last = ev.ts if self.last is None or ev.ts > self.last else self.last
        self.sources[str(ev.src) if ev.src else "-"] += 1
        if ev.action:
            self.actions[ev.action] += 1
        if len(self.lines) < 10 and ev.line:
            self.lines.append(ev.line)
        self.records += ev.records


@dataclass
class HuntResult:
    findings: list[Finding]
    first_suspicious: datetime | None
    events_read: int
    events_in_window: int
    exposed_seen: int


def _off_net(src: IPAddress | None, egress: tuple[IPNetwork, ...]) -> bool | None:
    """True if the address is outside every declared vendor range, None if no ranges are declared."""
    if not egress:
        return None
    if src is None:
        return True
    return not any(src in net for net in egress)


def hunt(
    inv: Inventory,
    inc: Incident,
    events: Iterable[LogEvent],
    *,
    volume_p: float = 1e-6,
    volume_ratio: float = 5.0,
    volume_min: int = 20,
) -> HuntResult:
    idx = inv.label_index()
    exposed = {c.id: c for c in inv.credentials if _in_scope(c, inv, inc)}
    egress = inv.vendors[inc.vendor].egress if inc.vendor in inv.vendors else ()
    grace = timedelta(minutes=inc.grace_minutes)
    dark = inc.vendor_dark + grace if inc.vendor_dark else None

    aggs: dict[tuple[str, str], _Agg] = {}
    unknown: dict[str, _Agg] = {}
    base_src: dict[str, set[str]] = defaultdict(set)
    base_count: Counter[str] = Counter()
    hourly: dict[str, Counter[datetime]] = defaultdict(Counter)
    window_events: list[tuple[LogEvent, Credential]] = []
    first_bad: datetime | None = None
    read = 0
    in_window = 0
    seen_exposed: set[str] = set()

    def agg(code: str, cred: str) -> _Agg:
        key = (code, cred)
        if key not in aggs:
            aggs[key] = _Agg(code, cred)
        return aggs[key]

    for ev in events:
        read += 1
        c = idx.get(ev.credential)
        if c is None:
            u = unknown.setdefault(ev.credential, _Agg("HU-UNINVENTORIED", ev.credential))
            u.add(ev)
            continue
        if c.id not in exposed:
            continue
        seen_exposed.add(c.id)
        if inc.baseline_start <= ev.ts < inc.compromise_start:
            if ev.src:
                base_src[c.id].add(str(ev.src))
            base_count[c.id] += 1
            continue
        if ev.ts < inc.compromise_start:
            continue
        in_window += 1
        window_events.append((ev, c))
        hourly[c.id][ev.ts.replace(minute=0, second=0, microsecond=0)] += 1

    for ev, c in sorted(window_events, key=lambda p: p[0].ts):
        flags: list[str] = []
        off = _off_net(ev.src, egress)
        if dark is not None and ev.ts >= dark:
            flags.append("HU-DARK")
        if off:
            flags.append("HU-OFFNET")
        if c.revoked_at is not None and ev.ts >= c.revoked_at + grace:
            if ev.outcome == "ok":
                flags.append("HU-POSTREVOKE-OK")
            elif ev.outcome == "denied":
                flags.append("HU-POSTREVOKE-DENIED")
        suspicious = bool(flags) or off is None
        if ev.outcome == "ok" and action_kind(ev.action) == "write" and suspicious:
            flags.append("HU-WRITE")
        if ev.src and base_count[c.id] and str(ev.src) not in base_src[c.id]:
            flags.append("HU-NEWIP")
        for code in flags:
            a = agg(code, c.id)
            a.add(ev)
            if code == "HU-POSTREVOKE-DENIED" and off:
                a.escalate = True
        if any(f not in ("HU-NEWIP",) for f in flags) and (first_bad is None or ev.ts < first_bad):
            first_bad = ev.ts

    tz = inc.compromise_start.tzinfo
    findings: list[Finding] = []
    for (code, cred), a in sorted(aggs.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        c = exposed[cred]
        sev = CODES[code].severity
        if a.escalate:
            sev = bump(sev, 1)
        if code == "HU-WRITE" and not egress:
            # No egress ranges declared and nothing else wrong: vendor and attacker look alike.
            only_write = not any(k[1] == cred and k[0] not in ("HU-WRITE", "HU-NEWIP") for k in aggs)
            if only_write:
                sev = bump(sev, -1)
        if c.environment != "prod":
            sev = bump(sev, -1)
        findings.append(
            Finding(
                code,
                sev,
                f"{c.id} ({c.vendor} -> {c.service})",
                _describe(a, tz),
                _evidence(a, tz),
            )
        )

    for cred, a in sorted(unknown.items()):
        findings.append(
            Finding(
                "HU-UNINVENTORIED",
                CODES["HU-UNINVENTORIED"].severity,
                cred,
                f"{a.count} call(s) with a credential label the inventory does not know",
                _evidence(a, tz),
            )
        )

    span_h = max(inc.baseline_days * 24.0, 1.0)
    for cred, buckets in sorted(hourly.items()):
        c = exposed[cred]
        lam = base_count[cred] / span_h
        worst: tuple[float, datetime, int] | None = None
        for hour, k in buckets.items():
            if k < volume_min:
                continue
            if lam > 0 and k < volume_ratio * lam:
                continue
            p = poisson_sf(k, max(lam, 1.0 / span_h))
            if p < volume_p and (worst is None or p < worst[0]):
                worst = (p, hour, k)
        if worst is not None:
            p, hour, k = worst
            hour = hour.astimezone(tz)
            findings.append(
                Finding(
                    "HU-VOLUME",
                    CODES["HU-VOLUME"].severity,
                    f"{c.id} ({c.vendor} -> {c.service})",
                    f"{k} calls in the hour from {hour.isoformat()} against a baseline of "
                    f"{lam:.2f}/h (P = {p:.2e})",
                    {"hour": hour.isoformat(), "calls": k, "baseline_per_hour": round(lam, 4), "p": p},
                )
            )

    return HuntResult(findings, first_bad, read, in_window, len(seen_exposed))


def _t(t: datetime | None, tz: tzinfo | None) -> str | None:
    return t.astimezone(tz).isoformat() if t is not None else None


def _describe(a: _Agg, tz: tzinfo | None) -> str:
    span = f"{_t(a.first, tz) or '?'} .. {_t(a.last, tz) or '?'}"
    top = ", ".join(f"{s} x{n}" for s, n in a.sources.most_common(3))
    return f"{a.count} call(s), {span}; from {top}"


def _evidence(a: _Agg, tz: tzinfo | None) -> dict[str, object]:
    return {
        "calls": a.count,
        "first": _t(a.first, tz),
        "last": _t(a.last, tz),
        "sources": dict(a.sources.most_common(20)),
        "actions": dict(a.actions.most_common(20)),
        "records": a.records,
        "log_lines": a.lines,
    }
