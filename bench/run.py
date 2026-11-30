"""Timing on synthetic logs: python bench/run.py (with src on PYTHONPATH)."""

from __future__ import annotations

import time
import tomllib

from vendorblast import synth
from vendorblast.blast import assess
from vendorblast.fields import k_anonymity, suppression_options
from vendorblast.hunt import hunt
from vendorblast.model import incident_from_dict, inventory_from_dict, iter_events


def main() -> None:
    inv = inventory_from_dict(tomllib.loads(synth.INVENTORY))
    inc = incident_from_dict(tomllib.loads(synth.INCIDENT))
    for per_hour in (3, 30, 150):
        lines = synth.logs(per_hour=per_hour)
        t = time.perf_counter()
        evs = list(iter_events(lines))
        parse = time.perf_counter() - t
        t = time.perf_counter()
        r = hunt(inv, inc, evs)
        h = time.perf_counter() - t
        print(
            f"hunt  {len(evs):>9,} events  parse {parse:6.2f} s  hunt {h:6.2f} s  findings {len(r.findings)}"
        )
    t = time.perf_counter()
    assess(inv, inc)
    print(f"blast {time.perf_counter() - t:.4f} s")
    import csv
    import io

    rows = list(csv.DictReader(io.StringIO(synth.members_sample(200_000))))
    t = time.perf_counter()
    k_anonymity(rows, ["birth_date", "gender", "postcode"])
    suppression_options(rows, ["birth_date", "gender", "postcode"])
    print(f"k-anonymity + suppression options, {len(rows):,} rows: {time.perf_counter() - t:.2f} s")


if __name__ == "__main__":
    main()
