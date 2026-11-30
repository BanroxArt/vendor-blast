"""Input model and loaders: inventory (TOML), incident (TOML), downstream logs (JSONL).

Every timestamp must carry a UTC offset. Vendor notices in this kind of incident are written in
the vendor's local time and logs are usually in UTC; a naive timestamp is the easiest way to
get a revocation latency wrong by nine hours, so the loader refuses it.

The inventory never holds a secret. A credential is identified by a label and, optionally, a
fingerprint (a prefix of the SHA-256 of the secret) that the downstream service also logs.
"""

from __future__ import annotations

import ipaddress
import json
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

CRED_KINDS = frozenset(
    {
        "api_key",
        "oauth_access",
        "oauth_refresh",
        "basic",
        "smtp_password",
        "webhook_secret",
        "db_password",
        "service_account_key",
        "signing_key",
        "other",
    }
)
FIELD_CLASSES = frozenset(
    {
        "direct",  # name, government ID, account or member number in clear
        "contact",  # email, phone, postal address
        "financial",  # account, card, income, credit limit, balance
        "quasi",  # date of birth, age, gender, postcode, region
        "pseudonym",  # an identifier after a transform
        "behaviour",  # page views, clicks, segments
        "aggregate",  # counts, bands with no row-level identity
        "other",
    }
)
TRANSFORMS = frozenset({"none", "hash", "hmac", "token", "encrypted", "truncated", "bucketed", "unknown"})
LEAK_CATEGORIES = frozenset({"credentials", "linked", "analytics", "cache", "accounts"})


class InputError(ValueError):
    """Input that cannot be read. The message names the file and the record."""


def parse_ts(value: object, where: str) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise InputError(f"{where}: not an ISO 8601 timestamp: {value!r}") from exc
    else:
        raise InputError(f"{where}: expected a timestamp, got {type(value).__name__}")
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise InputError(f"{where}: timestamp has no UTC offset: {value!r}")
    return dt


def parse_date(value: object, where: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError as exc:
            raise InputError(f"{where}: not an ISO date: {value!r}") from exc
    raise InputError(f"{where}: expected a date, got {type(value).__name__}")


def _opt_ts(raw: dict[str, Any], key: str, where: str) -> datetime | None:
    return parse_ts(raw[key], f"{where}.{key}") if key in raw else None


def _opt_date(raw: dict[str, Any], key: str, where: str) -> date | None:
    return parse_date(raw[key], f"{where}.{key}") if key in raw else None


def _str(raw: dict[str, Any], key: str, where: str, default: str | None = None) -> str:
    if key not in raw:
        if default is None:
            raise InputError(f"{where}: missing {key!r}")
        return default
    v = raw[key]
    if not isinstance(v, str) or not v.strip():
        raise InputError(f"{where}.{key}: expected a non-empty string")
    return v.strip()


def _strlist(raw: dict[str, Any], key: str, where: str) -> list[str]:
    v = raw.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise InputError(f"{where}.{key}: expected a list of strings")
    return [x.strip() for x in v if x.strip()]


def _bool(raw: dict[str, Any], key: str, where: str, default: bool = False) -> bool:
    v = raw.get(key, default)
    if not isinstance(v, bool):
        raise InputError(f"{where}.{key}: expected true or false")
    return v


def _networks(values: list[str], where: str) -> list[IPNetwork]:
    out: list[IPNetwork] = []
    for v in values:
        try:
            out.append(ipaddress.ip_network(v, strict=False))
        except ValueError as exc:
            raise InputError(f"{where}: bad network {v!r}") from exc
    return out


@dataclass(frozen=True)
class Vendor:
    id: str
    name: str
    status: str  # "active" or "ended"
    ended: date | None = None
    deletion_confirmed: date | None = None
    deletion_evidence: str = ""
    deletion_clause: bool = False
    egress: tuple[IPNetwork, ...] = ()


@dataclass(frozen=True)
class Credential:
    id: str
    vendor: str
    service: str
    kind: str
    scopes: tuple[str, ...] = ()
    capability: str = ""  # optional override: read, write, send, admin
    issuer: str = ""  # where it is revoked: console, API, or person
    environment: str = "prod"
    created: datetime | None = None
    rotated: datetime | None = None
    expires: datetime | None = None
    revoked_at: datetime | None = None  # revoked at the issuing service
    vendor_side_removed: datetime | None = None  # deleted or disabled in the vendor's console
    fingerprint: str = ""
    shared_with: tuple[str, ...] = ()
    access_token_revocation: bool | None = None  # does the issuer revoke access tokens with the grant
    access_token_ttl_hours: float | None = None

    def labels(self) -> set[str]:
        out = {self.id}
        if self.fingerprint:
            out.add(self.fingerprint)
        return out


@dataclass(frozen=True)
class FieldSpec:
    name: str
    cls: str
    transform: str = "none"
    domain: str = ""  # identifier space before the transform, e.g. "digits:10"
    granularity: str = ""  # e.g. "full date", "year", "prefecture"


@dataclass(frozen=True)
class Feed:
    id: str
    vendor: str
    dataset: str
    fields: tuple[FieldSpec, ...]
    records: int = 0
    includes_former: bool = False
    last_sent: datetime | None = None
    cacheable: bool = False


@dataclass(frozen=True)
class Inventory:
    org: str
    as_of: datetime | None
    vendors: dict[str, Vendor]
    credentials: tuple[Credential, ...]
    feeds: tuple[Feed, ...]
    rotation_days: int = 365
    revoke_target_hours: float = 24.0

    def label_index(self) -> dict[str, Credential]:
        idx: dict[str, Credential] = {}
        for c in self.credentials:
            for label in c.labels():
                idx[label] = c
        return idx


@dataclass(frozen=True)
class Incident:
    vendor: str
    compromise_start: datetime
    detected: datetime | None = None
    vendor_dark: datetime | None = None
    contained: datetime | None = None
    notice_received: datetime | None = None
    categories: frozenset[str] = frozenset()
    grace_minutes: float = 15.0
    baseline_days: float = 14.0
    title: str = ""

    @property
    def window_start(self) -> datetime:
        return self.compromise_start

    @property
    def baseline_start(self) -> datetime:
        return self.compromise_start - timedelta(days=self.baseline_days)


@dataclass(frozen=True)
class LogEvent:
    ts: datetime
    service: str
    credential: str
    src: IPAddress | None
    action: str
    outcome: str  # ok, denied, error
    records: int = 0
    line: int = 0


@dataclass
class Finding:
    code: str
    severity: str
    subject: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject": self.subject,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except OSError as exc:
        raise InputError(f"{path}: {exc.strerror}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise InputError(f"{path}: {exc}") from exc


def _table_list(raw: dict[str, Any], key: str, where: str) -> list[dict[str, Any]]:
    v = raw.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise InputError(f"{where}: [[{key}]] must be an array of tables")
    return v


def inventory_from_dict(raw: dict[str, Any], name: str = "inventory") -> Inventory:
    org_raw = raw.get("org", {})
    if not isinstance(org_raw, dict):
        raise InputError(f"{name}: [org] must be a table")
    org = _str(org_raw, "name", f"{name}.org", "unnamed")
    as_of = _opt_ts(org_raw, "as_of", f"{name}.org")
    rotation_days = org_raw.get("rotation_days", 365)
    target = org_raw.get("revoke_target_hours", 24)
    if not isinstance(rotation_days, int) or rotation_days <= 0:
        raise InputError(f"{name}.org.rotation_days: expected a positive integer")
    if not isinstance(target, int | float) or target <= 0:
        raise InputError(f"{name}.org.revoke_target_hours: expected a positive number")

    vendors: dict[str, Vendor] = {}
    for i, v in enumerate(_table_list(raw, "vendor", name)):
        where = f"{name}.vendor[{i}]"
        vid = _str(v, "id", where)
        if vid in vendors:
            raise InputError(f"{where}: duplicate vendor id {vid!r}")
        status = _str(v, "status", where, "active")
        if status not in ("active", "ended"):
            raise InputError(f"{where}.status: expected 'active' or 'ended'")
        vendors[vid] = Vendor(
            id=vid,
            name=_str(v, "name", where, vid),
            status=status,
            ended=_opt_date(v, "ended", where),
            deletion_confirmed=_opt_date(v, "deletion_confirmed", where),
            deletion_evidence=str(v.get("deletion_evidence", "")),
            deletion_clause=_bool(v, "deletion_clause", where),
            egress=tuple(_networks(_strlist(v, "egress", where), f"{where}.egress")),
        )

    creds: list[Credential] = []
    seen: set[str] = set()
    for i, c in enumerate(_table_list(raw, "credential", name)):
        where = f"{name}.credential[{i}]"
        cid = _str(c, "id", where)
        if cid in seen:
            raise InputError(f"{where}: duplicate credential id {cid!r}")
        seen.add(cid)
        vendor = _str(c, "vendor", where)
        if vendor not in vendors:
            raise InputError(f"{where}.vendor: unknown vendor {vendor!r}")
        kind = _str(c, "kind", where, "api_key")
        if kind not in CRED_KINDS:
            raise InputError(f"{where}.kind: unknown kind {kind!r}")
        capability = str(c.get("capability", "")).strip().lower()
        if capability and capability not in ("read", "write", "send", "admin"):
            raise InputError(f"{where}.capability: expected read, write, send or admin")
        fp = str(c.get("fingerprint", "")).strip().lower()
        if fp and (len(fp) < 8 or any(ch not in "0123456789abcdef" for ch in fp)):
            raise InputError(f"{where}.fingerprint: expected at least 8 hex characters of a SHA-256")
        atr = c.get("access_token_revocation")
        if atr is not None and not isinstance(atr, bool):
            raise InputError(f"{where}.access_token_revocation: expected true or false")
        ttl = c.get("access_token_ttl_hours")
        if ttl is not None and (not isinstance(ttl, int | float) or ttl < 0):
            raise InputError(f"{where}.access_token_ttl_hours: expected a non-negative number")
        creds.append(
            Credential(
                id=cid,
                vendor=vendor,
                service=_str(c, "service", where),
                kind=kind,
                scopes=tuple(_strlist(c, "scopes", where)),
                capability=capability,
                issuer=str(c.get("issuer", "")).strip(),
                environment=_str(c, "environment", where, "prod"),
                created=_opt_ts(c, "created", where),
                rotated=_opt_ts(c, "rotated", where),
                expires=_opt_ts(c, "expires", where),
                revoked_at=_opt_ts(c, "revoked_at", where),
                vendor_side_removed=_opt_ts(c, "vendor_side_removed", where),
                fingerprint=fp,
                shared_with=tuple(_strlist(c, "shared_with", where)),
                access_token_revocation=atr,
                access_token_ttl_hours=float(ttl) if ttl is not None else None,
            )
        )

    feeds: list[Feed] = []
    for i, f in enumerate(_table_list(raw, "feed", name)):
        where = f"{name}.feed[{i}]"
        vendor = _str(f, "vendor", where)
        if vendor not in vendors:
            raise InputError(f"{where}.vendor: unknown vendor {vendor!r}")
        specs: list[FieldSpec] = []
        for j, fs in enumerate(_table_list(f, "field", where)):
            fw = f"{where}.field[{j}]"
            cls = _str(fs, "class", fw)
            if cls not in FIELD_CLASSES:
                raise InputError(f"{fw}.class: unknown class {cls!r}")
            transform = _str(fs, "transform", fw, "none")
            if transform not in TRANSFORMS:
                raise InputError(f"{fw}.transform: unknown transform {transform!r}")
            specs.append(
                FieldSpec(
                    name=_str(fs, "name", fw),
                    cls=cls,
                    transform=transform,
                    domain=str(fs.get("domain", "")).strip(),
                    granularity=str(fs.get("granularity", "")).strip(),
                )
            )
        records = f.get("records", 0)
        if not isinstance(records, int) or records < 0:
            raise InputError(f"{where}.records: expected a non-negative integer")
        feeds.append(
            Feed(
                id=_str(f, "id", where),
                vendor=vendor,
                dataset=_str(f, "dataset", where, "unnamed"),
                fields=tuple(specs),
                records=records,
                includes_former=_bool(f, "includes_former", where),
                last_sent=_opt_ts(f, "last_sent", where),
                cacheable=_bool(f, "cacheable", where),
            )
        )

    return Inventory(
        org=org,
        as_of=as_of,
        vendors=vendors,
        credentials=tuple(creds),
        feeds=tuple(feeds),
        rotation_days=rotation_days,
        revoke_target_hours=float(target),
    )


def load_inventory(path: Path) -> Inventory:
    return inventory_from_dict(_load_toml(path), str(path))


def incident_from_dict(raw: dict[str, Any], name: str = "incident") -> Incident:
    inc = raw.get("incident", raw)
    if not isinstance(inc, dict):
        raise InputError(f"{name}: [incident] must be a table")
    cats = frozenset(_strlist(inc, "categories", name))
    unknown = cats - LEAK_CATEGORIES
    if unknown:
        raise InputError(f"{name}.categories: unknown {sorted(unknown)}")
    grace = inc.get("grace_minutes", 15)
    base = inc.get("baseline_days", 14)
    if not isinstance(grace, int | float) or grace < 0:
        raise InputError(f"{name}.grace_minutes: expected a non-negative number")
    if not isinstance(base, int | float) or base <= 0:
        raise InputError(f"{name}.baseline_days: expected a positive number")
    out = Incident(
        vendor=_str(inc, "vendor", name),
        compromise_start=parse_ts(inc.get("compromise_start"), f"{name}.compromise_start"),
        detected=_opt_ts(inc, "detected", name),
        vendor_dark=_opt_ts(inc, "vendor_dark", name),
        contained=_opt_ts(inc, "contained", name),
        notice_received=_opt_ts(inc, "notice_received", name),
        categories=cats,
        grace_minutes=float(grace),
        baseline_days=float(base),
        title=str(inc.get("title", "")),
    )
    for label in ("detected", "vendor_dark", "contained", "notice_received"):
        t = getattr(out, label)
        if t is not None and t < out.compromise_start:
            raise InputError(f"{name}.{label}: earlier than compromise_start")
    return out


def load_incident(path: Path) -> Incident:
    return incident_from_dict(_load_toml(path), str(path))


_OUTCOMES = {
    "ok": "ok",
    "success": "ok",
    "200": "ok",
    "denied": "denied",
    "401": "denied",
    "403": "denied",
    "unauthorized": "denied",
    "forbidden": "denied",
    "error": "error",
}


def parse_event(raw: dict[str, Any], where: str, line: int = 0) -> LogEvent:
    ts = parse_ts(raw.get("ts"), f"{where}.ts")
    cred = raw.get("credential")
    if not isinstance(cred, str) or not cred.strip():
        raise InputError(f"{where}: missing 'credential'")
    src_raw = raw.get("src")
    src: IPAddress | None = None
    if src_raw not in (None, ""):
        try:
            src = ipaddress.ip_address(str(src_raw))
        except ValueError as exc:
            raise InputError(f"{where}.src: bad address {src_raw!r}") from exc
    outcome_raw = str(raw.get("outcome", "ok")).strip().lower()
    outcome = _OUTCOMES.get(outcome_raw)
    if outcome is None:
        raise InputError(f"{where}.outcome: unknown outcome {outcome_raw!r}")
    records = raw.get("records", 0)
    if not isinstance(records, int) or isinstance(records, bool) or records < 0:
        raise InputError(f"{where}.records: expected a non-negative integer")
    return LogEvent(
        ts=ts,
        service=str(raw.get("service", "")).strip(),
        credential=cred.strip().lower() if _is_hex(cred.strip()) else cred.strip(),
        src=src,
        action=str(raw.get("action", "")).strip(),
        outcome=outcome,
        records=records,
        line=line,
    )


def _is_hex(s: str) -> bool:
    return len(s) >= 8 and all(ch in "0123456789abcdefABCDEF" for ch in s)


def iter_events(lines: Iterable[str], name: str = "log") -> Iterator[LogEvent]:
    for n, text in enumerate(lines, 1):
        text = text.strip()
        if not text or text.startswith("#"):
            continue
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InputError(f"{name}:{n}: not JSON ({exc.msg})") from exc
        if not isinstance(raw, dict):
            raise InputError(f"{name}:{n}: expected a JSON object")
        yield parse_event(raw, f"{name}:{n}", n)


def load_events(path: Path) -> list[LogEvent]:
    try:
        with path.open(encoding="utf-8") as fh:
            return list(iter_events(fh, str(path)))
    except OSError as exc:
        raise InputError(f"{path}: {exc.strerror}") from exc
