"""Blast radius of the credentials a breached vendor held, and a revocation queue.

A vendor that sends email, pushes notices or syncs segments for you holds keys to other
services. When the vendor is breached those keys are the part of the incident you can still
act on: the data that left is gone, but a key that is revoked at the service that issued it is
worth nothing to whoever copied it. Deleting the integration in the vendor's console does not
revoke anything at the issuer, and an OAuth refresh-token revocation may leave live access
tokens behind (RFC 7009, section 5).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from .codes import CODES, bump
from .model import Credential, Finding, Incident, Inventory

CAPABILITY_ORDER = ("read", "write", "send", "admin")

# Scope words, matched on token boundaries. The first matching tier from the top wins.
_B = r"(?i)(^|[^a-z])("
_E = r")($|[^a-z])"
_SCOPE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("admin", re.compile(_B + r"admin|owner|root|full[_-]?access|manage|superuser|\*" + _E)),
    (
        "send",
        re.compile(_B + r"send|mail[._:-]?send|messages?[._:-]?(write|send)|push|sms|notify|campaign" + _E),
    ),
    ("write", re.compile(_B + r"write|create|update|delete|modify|put|post|import|upload|edit" + _E)),
    ("read", re.compile(_B + r"read|get|list|view|export|download|query|readonly" + _E)),
)
_BROAD = re.compile(r"(?i)(^\*$|:\*$|^all$|full[_-]?access|admin|owner|superuser|root)")
# Kinds that, absent scopes, usually carry the whole account.
_FULL_KINDS = frozenset({"basic", "db_password", "service_account_key", "signing_key"})


def capability(c: Credential) -> str:
    """Highest capability the credential grants: read < write < send < admin.

    An explicit `capability` in the inventory wins. A credential with no scopes is treated as
    the most the kind allows: a password or a service-account key is the account; an API key
    with no recorded scopes is assumed to write, because most vendor integration keys do.
    """
    if c.capability:
        return c.capability
    best = -1
    for scope in c.scopes:
        for tier, pat in _SCOPE_RULES:
            if pat.search(scope):
                best = max(best, CAPABILITY_ORDER.index(tier))
                break
    if best >= 0:
        return CAPABILITY_ORDER[best]
    if c.kind in _FULL_KINDS:
        return "admin"
    if c.kind == "smtp_password":
        return "send"
    if c.kind == "webhook_secret":
        return "write"
    return "write"


def is_broad(c: Credential) -> bool:
    return any(_BROAD.search(s) for s in c.scopes)


@dataclass(frozen=True)
class QueueItem:
    rank: int
    credential: str
    vendor: str
    service: str
    capability: str
    environment: str
    status: str  # live, vendor-only, revoked, revoked-late, refresh-only
    revoke_by: datetime | None
    how: str
    score: int


def _status(c: Credential, inc: Incident | None, target_h: float) -> str:
    if c.revoked_at is None:
        return "vendor-only" if c.vendor_side_removed is not None else "live"
    if c.kind == "oauth_refresh" and c.access_token_revocation is not True:
        return "refresh-only"
    if inc is not None:
        ref = inc.notice_received or inc.detected or inc.compromise_start
        if c.revoked_at - ref > timedelta(hours=target_h):
            return "revoked-late"
    return "revoked"


def _in_scope(c: Credential, inv: Inventory, inc: Incident | None) -> bool:
    if inc is None:
        return True
    if c.vendor == inc.vendor:
        return not inc.categories or "credentials" in inc.categories
    vendor_creds = {x.fingerprint for x in inv.credentials if x.vendor == inc.vendor and x.fingerprint}
    return inc.vendor in c.shared_with or (bool(c.fingerprint) and c.fingerprint in vendor_creds)


def assess(
    inv: Inventory, inc: Incident | None, now: datetime | None = None
) -> tuple[list[Finding], list[QueueItem]]:
    """Findings for every exposed credential plus a ranked revocation queue.

    With no incident, every credential in the inventory is treated as if its vendor were the
    one breached: a dry run of the response plan.
    """
    findings: list[Finding] = []
    rows: list[tuple[int, Credential, str, str]] = []
    target_h = inv.revoke_target_hours
    fp_owners: dict[str, list[str]] = {}
    for c in inv.credentials:
        if c.fingerprint:
            fp_owners.setdefault(c.fingerprint, []).append(c.id)

    ref_now = now or (inv.as_of if inv.as_of else None)
    for c in inv.credentials:
        if not _in_scope(c, inv, inc):
            continue
        cap = capability(c)
        status = _status(c, inc, target_h)
        subject = f"{c.id} ({c.vendor} -> {c.service})"
        ev: dict[str, object] = {"capability": cap, "environment": c.environment, "kind": c.kind}
        live = status in ("live", "vendor-only")
        prod = c.environment == "prod"
        if status == "live":
            findings.append(_f("BL-LIVE", subject, "not revoked at the issuing service", ev))
        elif status == "vendor-only":
            ev2 = dict(ev, vendor_side_removed=_iso(c.vendor_side_removed))
            findings.append(
                _f("BL-VENDOR-ONLY", subject, "removed in the vendor console; issuer not told", ev2)
            )
        elif status == "refresh-only":
            ttl = c.access_token_ttl_hours
            detail = "issuer does not say it revokes access tokens with the grant"
            if ttl is not None and c.revoked_at is not None:
                detail += f"; access tokens may live until {_iso(c.revoked_at + timedelta(hours=ttl))}"
            findings.append(_f("BL-REFRESH-ONLY", subject, detail, ev))
        elif status == "revoked-late" and inc is not None and c.revoked_at is not None:
            ref = inc.notice_received or inc.detected or inc.compromise_start
            hours = (c.revoked_at - ref).total_seconds() / 3600
            findings.append(
                _f(
                    "BL-LATE",
                    subject,
                    f"revoked {hours:.1f} h after the notice (target {target_h:g} h)",
                    dict(ev, latency_hours=round(hours, 2)),
                )
            )
        if live and cap in ("write", "send", "admin"):
            findings.append(_f("BL-WRITE", subject, f"capability {cap}", ev))
        others = [x for x in fp_owners.get(c.fingerprint, []) if x != c.id] if c.fingerprint else []
        if c.shared_with or others:
            findings.append(
                _f(
                    "BL-SHARED",
                    subject,
                    "also held by " + ", ".join(sorted(set(c.shared_with) | set(others))),
                    ev,
                )
            )
        if is_broad(c):
            findings.append(_f("BL-BROAD", subject, "scopes: " + ", ".join(c.scopes), ev))
        last = c.rotated or c.created
        anchor = inc.compromise_start if inc else ref_now
        if last is not None and anchor is not None and anchor - last > timedelta(days=inv.rotation_days):
            days = (anchor - last).days
            findings.append(_f("BL-STALE", subject, f"last set {days} days before the incident", ev))
        if c.expires is None and c.kind not in ("oauth_access",):
            findings.append(_f("BL-NOEXPIRY", subject, "no expiry recorded", ev))
        if not c.issuer:
            findings.append(_f("BL-NOPATH", subject, "no issuer or revocation method recorded", ev))

        score = _score(cap, status, prod, bool(c.shared_with or others), is_broad(c))
        rows.append((score, c, cap, status))

    rows.sort(key=lambda r: (-r[0], r[1].id))
    queue: list[QueueItem] = []
    for rank, (score, c, cap, status) in enumerate(rows, 1):
        revoke_by = None
        if inc is not None and status in ("live", "vendor-only", "refresh-only"):
            ref = inc.notice_received or inc.detected or inc.compromise_start
            revoke_by = ref + timedelta(hours=target_h)
        queue.append(
            QueueItem(
                rank=rank,
                credential=c.id,
                vendor=c.vendor,
                service=c.service,
                capability=cap,
                environment=c.environment,
                status=status,
                revoke_by=revoke_by,
                how=c.issuer or "(not recorded)",
                score=score,
            )
        )
    return findings, queue


def _score(cap: str, status: str, prod: bool, shared: bool, broad: bool) -> int:
    s = {"read": 10, "write": 30, "send": 40, "admin": 50}[cap]
    s += {"live": 40, "vendor-only": 40, "refresh-only": 25, "revoked-late": 0, "revoked": 0}[status]
    s += 20 if prod else 0
    s += 10 if shared else 0
    s += 5 if broad else 0
    return s


def _f(code: str, subject: str, detail: str, ev: dict[str, object]) -> Finding:
    sev = CODES[code].severity
    # Non-production keys drop a step; the rest keep the code's default.
    if ev.get("environment") not in (None, "prod"):
        sev = bump(sev, -1)
    return Finding(code, sev, subject, detail, dict(ev))


def _iso(t: datetime | None) -> str | None:
    return t.isoformat() if t else None
