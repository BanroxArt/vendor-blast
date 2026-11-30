# Contributing

Useful contributions:

- Mappings from a provider's audit-log export (email delivery, CRM, push, SMS, cloud IAM) to the
  JSONL shape in `docs/format.md`, as a documented `jq` filter with a synthetic sample.
- Scope vocabularies the capability heuristic gets wrong, with the provider's documentation page.
- Pseudonym constructions seen in practice that `find_construction` misses, with a synthetic
  reproduction.
- Another public vendor-breach notice that changes a rule, with the passage quoted.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- Standard library only at runtime. No network calls. Nothing is ever sent to the services the
  tool reasons about.
- Every code goes in `src/vendorblast/codes.py` and `docs/codes.md`; a test keeps them in step and
  checks the quoted source sentence appears in the docs. Quote only what you have read.
- Parsers need a hypothesis test that they raise nothing but `InputError` on arbitrary input.
- Tests and examples use synthetic data only: RFC 5737 and RFC 3849 addresses, invented labels,
  fingerprints derived from labels. Never commit a real inventory, log, sample or secret.
