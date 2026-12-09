# Changelog

## Unreleased

- README: cacheable feeds are now described as "possibly leaked" (`FD-CACHE`), the wording in `codes.py`, `fields.py` and `docs/codes.md`. Before, the README said they "count as leaked".
- README: KARTE status page checked again on 9 December 2026 (PT). The incident opened on 13 November is still unresolved; its latest update is 2 December, 20:19 JST.

## 0.1.0 (2026-11-30)

First release. Credential blast radius and revocation queue, downstream log hunt, feed harm
tiers with k-anonymity and pseudonym checks, known-pair test for unkeyed hashes, offboarding
checks, evidence pack in text, JSON and Markdown. Codes sourced from PLAID's and MUFG Bank's KARTE
notices (13 to 30 November 2026), the Money Forward notice with its 30 November addendum, the
interagency third-party guidance, RFC 7009 and NIST IR 8053.
