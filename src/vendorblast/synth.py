"""Synthetic inputs for tests, examples and the benchmark.

Everything here is invented: the organisation, vendors, credentials, fingerprints and
customers. Addresses come from the RFC 5737 documentation ranges. The incident clock follows
the public KARTE timeline (compromise in the early hours of 13 November 2026 JST, detection
08:59, shutdown from 14:27, containment by 15:23) so the example reads like the real case;
nothing else is taken from it.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
from datetime import UTC, datetime, timedelta, timezone

JST = timezone(timedelta(hours=9))
T0 = datetime(2026, 11, 13, 1, 30, tzinfo=JST)
DETECTED = datetime(2026, 11, 13, 8, 59, tzinfo=JST)
DARK = datetime(2026, 11, 13, 14, 27, tzinfo=JST)
CONTAINED = datetime(2026, 11, 13, 15, 23, tzinfo=JST)
NOTICE = datetime(2026, 11, 13, 17, 0, tzinfo=JST)

VENDOR_NET = "192.0.2.0/27"
ATTACKER = ("203.0.113.7", "203.0.113.44", "198.51.100.23")


def fingerprint(label: str) -> str:
    """Stand-in for a SHA-256 prefix of a secret. Derived from the label; no secret exists."""
    return hashlib.sha256(("synthetic:" + label).encode()).hexdigest()[:16]


def member_pseudonym(member_no: str) -> str:
    """The weak construction the example feed uses on purpose: unkeyed SHA-256 of the number."""
    return hashlib.sha256(member_no.encode()).hexdigest()


INVENTORY = f"""\
# Synthetic inventory. Every name, key label and fingerprint is invented.
[org]
name = "Example Bank (synthetic)"
as_of = "2026-11-18T09:00:00+09:00"
rotation_days = 365
revoke_target_hours = 24

[[vendor]]
id = "cxp"
name = "Example CX platform"
status = "active"
deletion_clause = true
egress = ["{VENDOR_NET}", "2001:db8:cafe::/48"]

[[vendor]]
id = "oldmail"
name = "Former newsletter service"
status = "ended"
ended = 2025-06-30
deletion_clause = false

[[vendor]]
id = "survey"
name = "Former survey tool"
status = "ended"
ended = 2026-03-31
deletion_confirmed = 2026-04-20
deletion_evidence = "vendor deletion certificate, ticket VR-1182"
deletion_clause = true

[[credential]]
id = "cxp-mail-key"
vendor = "cxp"
service = "mail-delivery"
kind = "api_key"
scopes = ["mail.send", "templates.read"]
issuer = "mail-delivery console > Settings > API keys"
created = "2024-02-01T10:00:00+09:00"
fingerprint = "{fingerprint("cxp-mail-key")}"

[[credential]]
id = "cxp-crm-oauth"
vendor = "cxp"
service = "crm"
kind = "oauth_refresh"
scopes = ["contacts.read", "contacts.write"]
issuer = "crm admin > Connected apps > revoke"
created = "2026-01-10T10:00:00+09:00"
expires = "2027-01-10T10:00:00+09:00"
revoked_at = "2026-11-13T19:10:00+09:00"
access_token_revocation = false
access_token_ttl_hours = 12
fingerprint = "{fingerprint("cxp-crm-oauth")}"

[[credential]]
id = "cxp-push-key"
vendor = "cxp"
service = "push"
kind = "api_key"
scopes = ["push:send"]
issuer = "push console > Server keys"
created = "2025-09-01T10:00:00+09:00"
vendor_side_removed = "2026-11-13T18:00:00+09:00"
fingerprint = "{fingerprint("cxp-push-key")}"

[[credential]]
id = "cxp-dwh-sa"
vendor = "cxp"
service = "warehouse"
kind = "service_account_key"
scopes = ["dataset.read", "dataset.export"]
issuer = "cloud IAM > service accounts > keys"
created = "2023-05-01T10:00:00+09:00"
revoked_at = "2026-11-16T11:00:00+09:00"
fingerprint = "{fingerprint("cxp-dwh-sa")}"

[[credential]]
id = "cxp-sms-key"
vendor = "cxp"
service = "sms"
kind = "api_key"
scopes = ["sms.send"]
issuer = "sms console > API"
created = "2026-06-01T10:00:00+09:00"
expires = "2027-06-01T10:00:00+09:00"
revoked_at = "2026-11-13T16:05:00+09:00"
shared_with = ["oldmail"]
fingerprint = "{fingerprint("cxp-sms-key")}"

[[credential]]
id = "cxp-stg-mail"
vendor = "cxp"
service = "mail-delivery"
kind = "api_key"
environment = "stg"
scopes = ["*"]
created = "2026-08-01T10:00:00+09:00"
fingerprint = "{fingerprint("cxp-stg-mail")}"

[[credential]]
id = "oldmail-smtp"
vendor = "oldmail"
service = "smtp-relay"
kind = "smtp_password"
issuer = "relay admin > users"
created = "2022-04-01T10:00:00+09:00"

[[feed]]
id = "cxp-members"
vendor = "cxp"
dataset = "member table (linked)"
records = 412000
includes_former = true
cacheable = true
  [[feed.field]]
  name = "member_hash"
  class = "pseudonym"
  transform = "hash"
  domain = "digits:7"
  [[feed.field]]
  name = "birth_date"
  class = "quasi"
  granularity = "full date"
  [[feed.field]]
  name = "gender"
  class = "quasi"
  [[feed.field]]
  name = "postcode"
  class = "quasi"
  granularity = "postcode"
  [[feed.field]]
  name = "email"
  class = "contact"

[[feed]]
id = "cxp-segments"
vendor = "cxp"
dataset = "notice targeting segments"
records = 6500000
cacheable = true
  [[feed.field]]
  name = "age_band"
  class = "quasi"
  transform = "bucketed"
  [[feed.field]]
  name = "gender"
  class = "quasi"
  [[feed.field]]
  name = "region"
  class = "quasi"
  granularity = "prefecture"

[[feed]]
id = "cxp-events"
vendor = "cxp"
dataset = "app behaviour events"
records = 9100000
  [[feed.field]]
  name = "visitor_id"
  class = "pseudonym"
  transform = "hmac"
  [[feed.field]]
  name = "screen"
  class = "behaviour"

[[feed]]
id = "oldmail-list"
vendor = "oldmail"
dataset = "newsletter list"
records = 88000
last_sent = "2025-09-14T10:00:00+09:00"
  [[feed.field]]
  name = "name"
  class = "direct"
  [[feed.field]]
  name = "email"
  class = "contact"
"""

INCIDENT = f"""\
# Synthetic incident. The vendor clock follows the public KARTE timeline (JST).
[incident]
title = "CX platform breach (synthetic example)"
vendor = "cxp"
compromise_start = "{T0.isoformat()}"
detected = "{DETECTED.isoformat()}"
vendor_dark = "{DARK.isoformat()}"
contained = "{CONTAINED.isoformat()}"
notice_received = "{NOTICE.isoformat()}"
categories = ["credentials", "linked", "analytics", "cache"]
grace_minutes = 15
baseline_days = 14
"""


def _ev(
    ts: datetime, service: str, label: str, src: str, action: str, outcome: str = "ok", records: int = 0
) -> str:
    return json.dumps(
        {
            "ts": ts.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "service": service,
            "credential": label,
            "src": src,
            "action": action,
            "outcome": outcome,
            "records": records,
        },
        separators=(",", ":"),
    )


def logs(seed: int = 7, per_hour: int = 3, attack: bool = True) -> list[str]:
    """Downstream audit log lines (JSONL): two weeks of vendor baseline, then the incident."""
    rng = random.Random(seed)
    out: list[str] = []
    services = {
        "cxp-mail-key": ("mail-delivery", "mail.send"),
        "cxp-crm-oauth": ("crm", "contacts.list"),
        "cxp-push-key": ("push", "push.send"),
        "cxp-dwh-sa": ("warehouse", "dataset.query"),
        "cxp-sms-key": ("sms", "sms.send"),
    }
    vendor_ips = [f"192.0.2.{i}" for i in range(2, 12)]
    start = T0 - timedelta(days=14)
    t = start
    while t < DARK:
        for label, (svc, action) in services.items():
            for _ in range(rng.randint(max(0, per_hour - 2), per_hour + 2)):
                ts = t + timedelta(seconds=rng.randint(0, 3599))
                if ts >= DARK:
                    continue
                out.append(_ev(ts, svc, fingerprint(label), rng.choice(vendor_ips), action))
        t += timedelta(hours=1)
    if attack:
        fp = fingerprint
        # Off-network reads while the vendor was still running.
        for i in range(6):
            out.append(
                _ev(
                    T0 + timedelta(hours=3, minutes=i * 7),
                    "warehouse",
                    fp("cxp-dwh-sa"),
                    ATTACKER[2],
                    "dataset.export",
                    records=50_000,
                )
            )
        # After the vendor went dark: a mail campaign through the vendor's key.
        burst = DARK + timedelta(hours=5)
        for i in range(240):
            out.append(
                _ev(
                    burst + timedelta(seconds=i * 9),
                    "mail-delivery",
                    fp("cxp-mail-key"),
                    ATTACKER[0],
                    "campaign.send",
                    records=500,
                )
            )
        # Push key removed only in the vendor console: still accepted.
        for i in range(4):
            out.append(
                _ev(
                    DARK + timedelta(hours=6, minutes=i), "push", fp("cxp-push-key"), ATTACKER[1], "push.send"
                )
            )
        # CRM refresh token revoked; an access token minted before that still works for a while.
        crm_rev = datetime(2026, 11, 13, 19, 10, tzinfo=JST)
        out.append(
            _ev(
                crm_rev + timedelta(hours=2),
                "crm",
                fp("cxp-crm-oauth"),
                ATTACKER[0],
                "contacts.export",
                records=12_000,
            )
        )
        for i in range(5):
            out.append(
                _ev(
                    crm_rev + timedelta(hours=14, minutes=i),
                    "crm",
                    fp("cxp-crm-oauth"),
                    ATTACKER[0],
                    "contacts.list",
                    outcome="denied",
                )
            )
        # SMS key was revoked quickly; someone keeps trying it.
        sms_rev = datetime(2026, 11, 13, 16, 5, tzinfo=JST)
        for i in range(3):
            out.append(
                _ev(
                    sms_rev + timedelta(days=1, minutes=i),
                    "sms",
                    fp("cxp-sms-key"),
                    ATTACKER[1],
                    "sms.send",
                    outcome="denied",
                )
            )
        # A key nobody wrote down.
        out.append(
            _ev(
                DARK + timedelta(hours=7),
                "mail-delivery",
                "unlisted-key-label",
                ATTACKER[0],
                "suppressions.export",
            )
        )
    out.sort(key=lambda line: json.loads(line)["ts"])
    return out


def members_sample(n: int = 2000, seed: int = 11) -> str:
    """CSV with the quasi columns of the member feed: full birth date, gender, postcode."""
    rng = random.Random(seed)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["birth_date", "gender", "postcode"])
    for _ in range(n):
        y = rng.randint(1945, 2005)
        d = datetime(y, 1, 1) + timedelta(days=rng.randint(0, 364))
        w.writerow(
            [d.date().isoformat(), rng.choice("FM"), f"{rng.randint(100, 199)}-{rng.randint(0, 9999):04d}"]
        )
    return buf.getvalue()


def segments_sample(n: int = 2000, seed: int = 12) -> str:
    """CSV with the quasi columns of the segment feed: ten-year band, gender, one of 8 regions."""
    rng = random.Random(seed)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["age_band", "gender", "region"])
    for _ in range(n):
        w.writerow([f"{rng.randint(2, 7)}0s", rng.choice("FM"), f"R{rng.randint(1, 8)}"])
    return buf.getvalue()


def pairs(n: int = 20, seed: int = 13) -> str:
    """Known (original, pseudonym) pairs from the synthetic member feed's weak construction."""
    rng = random.Random(seed)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["original", "pseudonym"])
    for _ in range(n):
        m = f"{rng.randint(0, 9_999_999):07d}"
        w.writerow([m, member_pseudonym(m)])
    return buf.getvalue()
