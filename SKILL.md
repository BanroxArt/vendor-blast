---
name: vendor-blast
description: Respond to a breach at a SaaS vendor (marketing, CX, notification, email platform) that holds customer data and integration keys. Ranks keys to revoke at the issuer, hunts downstream API logs for use of those keys after the vendor's compromise, shutdown and revocation times, scores the data feeds sent to the vendor (harm tier, k-anonymity, unkeyed hashes posing as pseudonyms), and lists ended vendors still holding data or live keys. Engineering checklist, not legal advice.
---

# vendor-blast

Use when a vendor discloses a breach and someone asks which of our keys it held, whether anyone
used them, what customer data it had, or whether a "hashed" ID is safe. Also for a dry run of
vendor offboarding.

1. Build the inventory from the vendor's integration settings and each issuing service's key
   list: one `[[credential]]` per key with `vendor`, `service`, `kind`, `scopes`, `issuer`,
   `revoked_at` (at the issuer only), and a `fingerprint` if the downstream logs carry one. One
   `[[feed]]` per data export to the vendor with each field's class and transform.
2. Write the incident from the vendor's notices: `compromise_start` (earliest time it allows),
   `vendor_dark`, `notice_received`, `categories`. Keep the vendor's UTC offset.
3. Run `vblast blast --inventory ... --incident ...` first and work the revocation queue top
   down. A key deleted in the vendor console is not revoked.
4. Export downstream API logs from baseline_days before compromise to now, map them to JSONL,
   and run `vblast hunt`. `HU-DARK`, `HU-POSTREVOKE-OK` and `HU-WRITE` go to incident response
   at once.
5. Run `vblast fields` with samples and `vblast pseudo --pairs` for every hashed identifier.
   Use the tiers to scope customer notices and phishing warnings.
6. `vblast pack --format md` for the evidence file; it records SHA-256 of every input.

Rules for the agent: the tool reads files only and changes nothing; never paste secrets,
fingerprints of live secrets or recovered originals into chat or tickets; say when egress
ranges or revocation times were not available, since several codes depend on them; a finding
is a lead for people to check, not proof of misuse. Engineering checklist, not legal advice.
