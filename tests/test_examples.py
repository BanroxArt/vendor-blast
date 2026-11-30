from __future__ import annotations

import subprocess
import sys

from vendorblast import synth

from .conftest import ROOT


def test_examples_match_generator() -> None:
    ex = ROOT / "examples"
    assert (ex / "inventory.toml").read_text() == synth.INVENTORY
    assert (ex / "incident.toml").read_text() == synth.INCIDENT
    assert (ex / "logs.jsonl").read_text() == "\n".join(synth.logs()) + "\n"
    assert (ex / "members-sample.csv").read_text() == synth.members_sample()
    assert (ex / "member-pairs.csv").read_text() == synth.pairs()


def test_examples_use_documentation_addresses_only() -> None:
    import ipaddress
    import json

    for line in (ROOT / "examples" / "logs.jsonl").read_text().splitlines():
        src = json.loads(line)["src"]
        ip = ipaddress.ip_address(src)
        assert any(
            ip in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        )


def test_module_entry_point() -> None:
    r = subprocess.run(
        [sys.executable, "-m", "vendorblast", "--version"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "src")},
    )
    assert r.returncode == 0 and "vendor-blast" in r.stdout
