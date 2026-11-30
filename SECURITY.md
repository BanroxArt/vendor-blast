# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository
(Security tab). Please do not open a public issue for it.

In scope:

- Input that makes a reader crash with anything other than an input error, hang or use
  unbounded memory.
- A path by which an original identifier recovered by `pseudo --enumerate` reaches output.
- A credential state judged revoked when the inventory says otherwise, or a downstream call after
  a cut-off that is not reported.

Never attach real inventories, downstream logs, customer samples, credentials or fingerprints of
live secrets to a report. Reproduce with `vendorblast.synth`.
