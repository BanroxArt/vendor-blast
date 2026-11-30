from __future__ import annotations

import json
from pathlib import Path

import pytest

from vendorblast import synth
from vendorblast.cli import main


@pytest.fixture()
def files(tmp_path: Path) -> dict[str, Path]:
    out = {
        "inv": tmp_path / "inventory.toml",
        "inc": tmp_path / "incident.toml",
        "logs": tmp_path / "logs.jsonl",
        "members": tmp_path / "members.csv",
        "pairs": tmp_path / "pairs.csv",
    }
    out["inv"].write_text(synth.INVENTORY)
    out["inc"].write_text(synth.INCIDENT)
    out["logs"].write_text("\n".join(synth.logs()) + "\n")
    out["members"].write_text(synth.members_sample(500))
    out["pairs"].write_text(synth.pairs(8))
    return out


def test_pack_json(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(
        [
            "pack",
            "--inventory",
            str(files["inv"]),
            "--incident",
            str(files["inc"]),
            "--logs",
            str(files["logs"]),
            "--sample",
            f"cxp-members={files['members']}",
            "--format",
            "json",
        ]
    )
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["high"] > 0
    assert data["queue"][0]["credential"] == "cxp-mail-key"
    assert set(data["inputs"]) == {"inventory.toml", "incident.toml", "logs.jsonl", "members.csv"}
    assert all(len(h) == 64 for h in data["inputs"].values())
    assert data["stats"]["events_read"] > 5000
    assert data["timeline"][0]["event"].startswith("compromise start")
    assert data["note"] == "Engineering checklist, not legal advice."


def test_pack_markdown_to_file(files: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "pack.md"
    rc = main(
        [
            "pack",
            "--inventory",
            str(files["inv"]),
            "--incident",
            str(files["inc"]),
            "--logs",
            str(files["logs"]),
            "--format",
            "md",
            "--out",
            str(out),
        ]
    )
    assert rc == 1
    text = out.read_text()
    assert text.startswith("# Vendor breach response pack")
    assert "## Revocation queue" in text and "## Sources for the codes above" in text
    assert "https://pdf.irpocket.com/C4165/xoA3/Laiu/fPWu/c2dr.pdf" in text


def test_fail_on_and_min_severity(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["offboard", "--inventory", str(files["inv"]), "--min-severity", "high", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert {f["severity"] for f in data["findings"]} == {"high"}
    # Nothing shown at critical-equivalent level when filtered above everything that is there.
    rc = main(
        [
            "fields",
            "--inventory",
            str(files["inv"]),
            "--incident",
            str(files["inc"]),
            "--min-severity",
            "high",
            "--fail-on",
            "high",
            "--format",
            "json",
        ]
    )
    assert rc == 1


def test_blast_text(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["blast", "--inventory", str(files["inv"]), "--incident", str(files["inc"])])
    out = capsys.readouterr().out
    assert rc == 1
    assert "Revocation queue" in out and "cxp-mail-key" in out
    assert out.rstrip().endswith("Engineering checklist, not legal advice.")


def test_hunt_needs_logs(files: dict[str, Path]) -> None:
    with pytest.raises(SystemExit):
        main(["hunt", "--inventory", str(files["inv"]), "--incident", str(files["inc"])])


def test_hunt_runs(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(
        [
            "hunt",
            "--inventory",
            str(files["inv"]),
            "--incident",
            str(files["inc"]),
            "--logs",
            str(files["logs"]),
            "--format",
            "json",
        ]
    )
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert any(f["code"] == "HU-DARK" for f in data["findings"])
    assert data["queue"] == []


def test_pseudo_detects_and_enumerates(
    files: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(["pseudo", "--pairs", str(files["pairs"]), "--domain", "digits:10"])
    out = capsys.readouterr().out
    assert rc == 1 and "UNKEYED: sha256" in out and "10.0 seconds" in out
    targets = tmp_path / "t.csv"
    import hashlib

    targets.write_text(
        "pseudonym\n" + "\n".join(hashlib.sha256(f"{i:04d}".encode()).hexdigest() for i in (7, 4242)) + "\n"
    )
    pairs4 = tmp_path / "p4.csv"
    pairs4.write_text(
        "original,pseudonym\n"
        + "\n".join(f"{i:04d},{hashlib.sha256(f'{i:04d}'.encode()).hexdigest()}" for i in (1, 2, 3))
        + "\n"
    )
    rc = main(["pseudo", "--pairs", str(pairs4), "--domain", "digits:4", "--enumerate", str(targets)])
    out = capsys.readouterr().out
    assert rc == 1 and "recovered 2 of 2" in out
    assert "4242" not in out  # originals are never printed


def test_pseudo_keyed_is_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from vendorblast.pseudo import keyed_reference

    p = tmp_path / "p.csv"
    p.write_text(
        "original,pseudonym\n"
        + "\n".join(f"{i},{keyed_reference(b'x' * 32, str(i))}" for i in range(5))
        + "\n"
    )
    assert main(["pseudo", "--pairs", str(p)]) == 0
    assert "no unkeyed construction" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv_tail, msg",
    [
        (["blast", "--inventory", "missing.toml"], "missing.toml"),
        (["pseudo", "--pairs", "missing.csv"], "missing.csv"),
    ],
)
def test_input_errors_exit_2(argv_tail: list[str], msg: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv_tail) == 2
    assert msg in capsys.readouterr().err


def test_incident_vendor_must_exist(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    files["inc"].write_text(synth.INCIDENT.replace('vendor = "cxp"', 'vendor = "ghost"'))
    assert main(["blast", "--inventory", str(files["inv"]), "--incident", str(files["inc"])]) == 2
    assert "ghost" in capsys.readouterr().err


def test_bad_sample_spec(files: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["fields", "--inventory", str(files["inv"]), "--sample", "nofeedpath"])
    assert rc == 2 and "FEED=CSV" in capsys.readouterr().err


def test_codes_lists_every_code(capsys: pytest.CaptureFixture[str]) -> None:
    from vendorblast.codes import CODES

    assert main(["codes"]) == 0
    out = capsys.readouterr().out
    assert all(code in out for code in CODES)
