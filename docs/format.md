# Input formats

All timestamps are ISO 8601 with a UTC offset (`2026-11-13T08:59:00+09:00` or `...Z`). A
timestamp without an offset is refused: vendor notices come in the vendor's local time and logs
in UTC, and a silent guess moves a revocation by hours. Dates (`ended`, `deletion_confirmed`) are
plain `YYYY-MM-DD`.

No input ever contains a secret. Credentials are named by a label and, if the downstream logs
can carry it, a fingerprint: the first 8 or more hex characters of the SHA-256 of the secret.

## Inventory (TOML)

```toml
[org]
name = "Example Bank"
as_of = "2026-11-18T09:00:00+09:00"   # reference time for offboarding day counts
rotation_days = 365                   # BL-STALE limit
revoke_target_hours = 24              # BL-LATE limit and the queue's revoke-by time

[[vendor]]
id = "cxp"                            # referenced by credentials, feeds and the incident
name = "Example CX platform"
status = "active"                     # or "ended"
ended = 2025-06-30                    # for ended vendors
deletion_confirmed = 2025-07-20       # omit if not confirmed
deletion_evidence = "certificate, ticket VR-1182"
deletion_clause = true                # return-or-destruction clause in the contract
egress = ["192.0.2.0/27", "2001:db8:cafe::/48"]   # the vendor's published source ranges

[[credential]]
id = "cxp-mail-key"                   # unique label
vendor = "cxp"                        # who holds it
service = "mail-delivery"             # what it opens
kind = "api_key"                      # api_key, oauth_access, oauth_refresh, basic, smtp_password,
                                      # webhook_secret, db_password, service_account_key, signing_key, other
scopes = ["mail.send"]                # as the issuer names them
capability = "send"                   # optional override: read, write, send, admin
issuer = "mail console > API keys"    # where and how it is revoked
environment = "prod"                  # anything else drops findings one step
created = "2024-02-01T10:00:00+09:00"
rotated = "2025-02-01T10:00:00+09:00"
expires = "2027-02-01T10:00:00+09:00"
revoked_at = "2026-11-13T19:10:00+09:00"            # revoked AT THE ISSUER
vendor_side_removed = "2026-11-13T18:00:00+09:00"   # deleted in the vendor console only
fingerprint = "a1b2c3d4e5f60718"
shared_with = ["oldmail"]             # other vendors or systems holding the same secret
access_token_revocation = false       # oauth_refresh: does the issuer kill access tokens too
access_token_ttl_hours = 12

[[feed]]
id = "cxp-members"
vendor = "cxp"
dataset = "member table"
records = 412000
includes_former = true                # former customers in the feed
cacheable = true                      # can pass through the vendor's real-time cache
last_sent = "2026-11-12T23:00:00+09:00"
  [[feed.field]]
  name = "member_hash"
  class = "pseudonym"                 # direct, contact, financial, quasi, pseudonym, behaviour,
                                      # aggregate, other
  transform = "hash"                  # none, hash (unkeyed), hmac, token, encrypted, truncated,
                                      # bucketed, unknown
  domain = "digits:7"                 # space before the transform: digits|alnum|hex|alpha:N or :N-M
  granularity = ""                    # for quasi fields: "full date", "postcode", "prefecture", ...
```

## Incident (TOML)

```toml
[incident]
title = "CX platform breach"
vendor = "cxp"
compromise_start = "2026-11-13T01:30:00+09:00"   # earliest known attacker activity
detected = "2026-11-13T08:59:00+09:00"
vendor_dark = "2026-11-13T14:27:00+09:00"        # vendor says all services stopped
contained = "2026-11-13T15:23:00+09:00"
notice_received = "2026-11-13T17:00:00+09:00"    # when you were told; anchors BL-LATE
categories = ["credentials", "linked", "analytics", "cache"]   # also "accounts"
grace_minutes = 15                               # after vendor_dark and after each revocation
baseline_days = 14                               # history before compromise_start
```

`categories` decides scope: credentials are in scope with `credentials`; feeds with `linked` or
`analytics`, and cacheable feeds with `cache`. An empty list means everything.

When the vendor's account of the start time is vague ("in the early hours of"), put the earliest
time it allows. A start that is too early only grows the window; one that is too late moves
attacker calls into the baseline.

## Downstream logs (JSONL)

One JSON object per line, from the services the vendor's keys open:

```json
{"ts":"2026-11-13T10:27:00Z","service":"mail-delivery","credential":"cxp-mail-key",
 "src":"203.0.113.7","action":"campaign.send","outcome":"ok","records":500}
```

- `credential`: the inventory `id` or `fingerprint`. Hex labels are matched case-insensitively.
- `src`: IPv4 or IPv6. A missing source counts as outside the vendor's ranges.
- `outcome`: `ok`/`success`/`200`, `denied`/`401`/`403`/`unauthorized`/`forbidden`, or `error`.
- `action`: free text. Words such as send, create, update, delete, export, import, upload,
  campaign or webhook mark it as state-changing or data-moving.
- `records`: optional count of rows or messages affected.

Lines that are empty or start with `#` are skipped. Map your provider's export to this shape with
`jq`; keep the original export and hash both.

## Samples (CSV)

`--sample FEED=path.csv`: a header row naming at least the feed's quasi fields, one row per
person. Use a synthetic population with your real marginals, or an internal extract that never
leaves your environment.

## Known pairs (CSV)

`vblast pseudo --pairs pairs.csv`: columns `original,pseudonym`, a handful of rows from your own
system. `--enumerate targets.csv` takes a `pseudonym` column.

## Exit codes

0: no shown finding at or above `--fail-on`. 1: at least one. 2: unreadable input; the message
names the file and record.
