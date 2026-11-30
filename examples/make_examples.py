"""Regenerate the synthetic example inputs in this directory."""

from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from vendorblast import synth  # noqa: E402


def main() -> None:
    (HERE / "inventory.toml").write_text(synth.INVENTORY, encoding="utf-8")
    (HERE / "incident.toml").write_text(synth.INCIDENT, encoding="utf-8")
    (HERE / "logs.jsonl").write_text("\n".join(synth.logs()) + "\n", encoding="utf-8")
    (HERE / "members-sample.csv").write_text(synth.members_sample(), encoding="utf-8")
    (HERE / "segments-sample.csv").write_text(synth.segments_sample(), encoding="utf-8")
    pairs = synth.pairs()
    (HERE / "member-pairs.csv").write_text(pairs, encoding="utf-8")
    rows = list(csv.DictReader(io.StringIO(pairs)))
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["pseudonym"])
    for row in rows:
        w.writerow([row["pseudonym"]])
    (HERE / "member-pseudonyms.csv").write_text(buf.getvalue(), encoding="utf-8")


if __name__ == "__main__":
    main()
