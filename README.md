# vendor-blast

Response kit for the day a SaaS vendor that holds your customer data and your integration keys
gets breached. It ranks the keys to revoke, hunts the downstream logs for anyone using them,
scores what the vendor held about your customers, and lists the ended relationships where your
data and keys were never cleaned up.

Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com).

Engineering checklist, not legal advice.

## Why

On 13 November 2026 an attacker got into KARTE, the customer-experience platform run by PLAID,
Inc. of Tokyo (TSE Growth 4165; not the US open-banking company Plaid). PLAID's own filings tell
the story in four steps:

- [13 November](https://pdf.irpocket.com/C4165/xoA3/Laiu/qCUD/WYIe.pdf): unauthorised access
  detected, every KARTE service shut down.
- [16 November](https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf): a server vulnerability
  let the attacker steal connection credentials, read data out of the databases and take over
  PLAID accounts to reach the admin screens (detected 08:59 JST, shutdown from about 14:27,
  contained by about 15:23). Among what leaked: the secret keys and access tokens KARTE used to
  drive its clients' other services, such as email delivery. PLAID asked every client to revoke
  them, warning that otherwise the connected services could see "unintended writing or leaking of
  data" (our translation).
- [20 November](https://www2.jpx.co.jp/disc/41650/140120261119583758.pdf): the investigation
  results, which describe the entry point differently from 16 November (a flaw in the internal
  processing of part of a public data-retrieval route); we keep both wordings. The counts are of
  client companies per category: integration credentials 754, linked customer data 570, behaviour
  analytics 487, and up to 409 for the end-user cache (an estimated maximum). PLAID says some
  companies fall in more than one category, so the four counts do not add up to the number of
  companies affected, and it published no unique total. For the cache PLAID cannot tell leaked
  data from data that was not, so it treats everything that may have been in it as possibly
  leaked. Data from clients whose contracts had ended was included; PLAID's terms required
  deletion and it had not happened. Phased restart targeted for mid-January 2027.
- The clients' own notices show the spread of harm. MUFG Bank, Ltd.
  ([18 November](https://www.bk.mufg.jp/news/news2026/pdf/news1118.pdf)) reported a confirmed
  leak of about 6.5 million records of customers' gender, age and residential region, which it
  had provided to PLAID under an outsourcing contract, and said the leaked information does not
  include information that would let a third party identify a customer or contact one (our
  translation). Its [30 November follow-up](https://www.bk.mufg.jp/news/news2026/pdf/news1130.pdf)
  reports a possible additional leak of about 50,000 customer management numbers, which it
  describes as numbers on which transformation was performed so that the original number would
  not be known. [Money Forward](https://corp.moneyforward.com/news/info/20261120-mf-press-1/)
  published a notice on 20 November and added a 30 November addendum to the same page; it covers
  Money Forward, Inc. and Money Forward X Co., Ltd. and concerns internal identifiers and email
  addresses, and the addendum revises the counts and adds employee details.
- Use of the stolen keys: PLAID warned that unless the keys were revoked, connected services
  could see unintended writing or leaking of data. None of the notices we read says the keys were
  used against a connected service. As of their notices MUFG Bank and Money Forward said they had
  not confirmed fraudulent use or other harm arising from the incident.
- [KARTE's status page](https://status.karte.io/) carried an incident opened on 13 November; as
  we fetched it on 30 November (PT) its last update was 19 November, 11:08 JST, and it was still
  listed as unresolved. As of 9 December 2026 (PT) the incident is still unresolved (status
  "investigating", page indicator "Major System Outage"). Its latest update, 2 December, 20:19 JST,
  says PLAID is contacting affected customers one by one and answering their questions, following
  its 20 November press release, that the page will be updated once a date for restarting the
  service is known, and that other notices will go on PLAID's progress page (plaid.co.jp/notice)
  or to customers individually (our summary).

Nothing here is specific to KARTE or Japan. A marketing, notification or CX platform that sends
email for you, syncs segments to your CRM or pops notices in your app holds keys to those systems
and a copy of whatever customer fields you chose to send. When it is breached, three questions
decide how bad your week is: which of your keys did it hold and are they dead at the issuer;
has anyone used them; and what exactly did you send. This tool answers them from files you
already have.

## What it does

Seven commands, standard library only, no network calls. It reads files and writes a report;
it never touches the services it reasons about.

| command | input | output |
|---|---|---|
| `blast` | inventory, incident | exposed credentials and a ranked revocation queue with deadlines |
| `hunt` | inventory, incident, downstream logs (JSONL) | use of the vendor's keys after compromise |
| `fields` | inventory, incident, optional samples | harm tier per feed, k-anonymity, weak pseudonyms |
| `pseudo` | known (original, pseudonym) pairs | whether your "transform" is an unkeyed hash, and how fast it falls |
| `offboard` | inventory | ended vendors still holding data or live keys |
| `pack` | all of the above | one evidence pack with a timeline and SHA-256 of every input |
| `codes` | none | the finding codes and their sources |

### Credentials (`blast`)

Every credential the breached vendor held, plus any credential with the same fingerprint held
elsewhere, gets a status:

- `live`: never revoked at the issuing service (`BL-LIVE`).
- `vendor-only`: deleted or disabled in the vendor's console, which revokes nothing at the
  issuer (`BL-VENDOR-ONLY`).
- `refresh-only`: an OAuth refresh token revoked at an issuer that does not say it revokes the
  access tokens from the same grant. RFC 7009 section 5 is explicit that those can stay valid
  (`BL-REFRESH-ONLY`); the report gives the latest time they could still work.
- `revoked-late` against the inventory's `revoke_target_hours` from the vendor's notice
  (`BL-LATE`), or `revoked`.

Capability comes from scopes (read < write < send < admin) or from the kind: a password or a
service-account key is the whole account. The queue ranks live production keys that can send or
write first, then shared and broad keys. Also reported: keys shared with another vendor
(`BL-SHARED`), wildcard or admin scopes, no rotation within the limit, no expiry, and no recorded
way to revoke.

Without `--incident`, `blast` treats every vendor as breached: a dry run of the plan you will
want on the day.

### Logs (`hunt`)

The logs that matter are the downstream services' API logs, not the vendor's. The incident file
gives four cut-offs and the tool uses all of them:

- Before `compromise_start` (back `baseline_days`): baseline, never flagged.
- After `vendor_dark` plus `grace_minutes`: the vendor said it had stopped every service, so a
  call with its key is not the vendor (`HU-DARK`). KARTE's shutdown was phased, hence the grace.
- After a credential's `revoked_at` plus grace: success means the revocation did not take
  (`HU-POSTREVOKE-OK`); denied calls mean someone still holds the key (`HU-POSTREVOKE-DENIED`,
  raised to high from outside the vendor's ranges).
- Outside the vendor's declared `egress` ranges after compromise start: `HU-OFFNET`.

On top of those: state-changing, sending or exporting calls that are otherwise suspicious
(`HU-WRITE`), the worst hourly burst against the credential's baseline with a Poisson tail
probability (`HU-VOLUME`), addresses never seen in the baseline (`HU-NEWIP`), and credential
labels the inventory does not know (`HU-UNINVENTORIED`). Findings carry first and last time in
the incident's own UTC offset, top sources, actions, record counts and the log line numbers.

### Data (`fields`, `pseudo`)

Each feed you send to the vendor is a list of fields with a class (direct, contact, financial,
quasi, pseudonym, behaviour, aggregate) and a transform. A feed is `high` if it held direct
identifiers, contact data or financial attributes in clear; `medium` if it held a weak pseudonym,
a quasi-identifier set that singles people out, or former customers; `low` otherwise, with a
`FD-LOW` line recording why.

- k-anonymity: give a sample (`--sample FEED=CSV`, synthetic or internal) with the feed's quasi
  columns. The tool reports the smallest class, how many rows are unique, and which one or two
  columns to stop sending to get above `--k`. Without a sample, three or more quasi fields with a
  fine-grained one (full date of birth, postcode) is reported as likely unique.
- Pseudonyms: a field marked `transform = "hash"` with a declared `domain` such as `digits:10`
  gets the size of the space and the time to enumerate it at `--hash-rate` (default 1e9/s;
  10^10 ten-digit numbers is ten seconds). `vblast pseudo --pairs` takes a few (original,
  pseudonym) pairs from your own system and tries MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 with common
  normalisations, encodings, truncation and any constant salt you name. If one reproduces every
  pair, the transform is unkeyed whatever the design document says. `--enumerate` shows it on
  small synthetic spaces and never prints originals.
- If the vendor's cache was in scope, every cacheable feed counts as possibly leaked (`FD-CACHE`), as PLAID does for its end-user cache.

This module says nothing about MUFG's transform, which is not public. It tells you about yours.

### Ended relationships (`offboard`)

Vendors marked `ended` with no confirmed deletion, a confirmation with no evidence, credentials
still live, or feeds still sent after the end date; and any vendor with no return-or-destruction
clause on record. The interagency third-party guidance lists exactly these at termination.

## Install and run

```sh
pip install -e .            # Python 3.11+, no runtime dependencies
cd examples
vblast pack --inventory inventory.toml --incident incident.toml --logs logs.jsonl \
  --sample cxp-members=members-sample.csv --sample cxp-segments=segments-sample.csv --format md
vblast pseudo --pairs member-pairs.csv --domain digits:7
```

Exit status: 0 below `--fail-on` (default `high`), 1 at or above it, 2 for unreadable input.
`--min-severity` hides findings below a level and leaves them out of the exit status.

## Worked example

`examples/` is synthetic: an invented bank, a CX vendor `cxp` whose clock follows the public
KARTE timeline, two ended vendors and two weeks of downstream logs from RFC 5737 addresses. The
pack finds:

- Revocation queue: the production mail key first (`live`, can send), then the push key deleted
  only in the vendor console, then a CRM refresh token revoked at an issuer that keeps access
  tokens alive for 12 hours.
- A 240-message campaign through the mail key five hours after the vendor went dark, from one
  new address, at about 74 times the hourly baseline.
- Warehouse exports from outside the vendor's ranges three hours after compromise start, while
  the vendor was still running, and the warehouse key revoked 66 hours after the notice.
- A CRM export two hours after its refresh token was revoked; denied SMS calls a day after that
  key was revoked.
- The member feed: email in clear, an unkeyed SHA-256 of a 7-digit member number, full birth
  date plus gender plus postcode unique for every sample row. The segment feed (ten-year band,
  gender, region) is `low`.
- A newsletter vendor that ended in June 2025: no deletion confirmed, SMTP password still live,
  a list still sent in September.

`docs/format.md` describes every input field.

## Limits

- It is only as good as the inventory. Keys that nobody wrote down show up only if the
  downstream logs carry a label (`HU-UNINVENTORIED`).
- Egress ranges, revocation times and contract states are taken as given. The tool does not
  call any service to check them; call the issuer's API and record the result.
- Capability from scope names is a heuristic. Set `capability` where it matters.
- `HU-WRITE` without declared egress ranges cannot tell the vendor from an attacker, so it is
  reported a step lower.
- k-anonymity on a sample estimates uniqueness in the sample. Population uniqueness is higher
  for small samples and the threshold is a policy choice.
- Known-pair testing proves a transform unkeyed when it matches. A miss means none of the tried
  constructions match, not that the transform is sound.
- Tested on synthetic data only.

## Sources

See `docs/sources.md` for the primary sources, the passages used and what could not be read.
Japanese passages are quoted in the original in `docs/codes.md`, each with an English gloss.

## License

MIT. Copyright (c) 2026 Banrox Inc.
