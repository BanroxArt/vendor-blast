from __future__ import annotations

import re
import tomllib

from vendorblast.codes import CODES, SOURCE_URLS

from .conftest import ROOT


def _flat(text: str) -> str:
    return re.sub(r"\s+", "", text.replace("\n> ", ""))


def test_codes_doc_matches_table() -> None:
    doc = (ROOT / "docs" / "codes.md").read_text()
    listed = set(re.findall(r"^### `([A-Z]+-[A-Z0-9-]+)`", doc, re.M))
    assert listed == set(CODES)
    flat = _flat(doc)
    for code, c in CODES.items():
        if c.source != "own":
            assert c.quote, code
            assert _flat(c.quote) in flat, code
        else:
            assert not c.quote, code


def test_every_cited_source_is_in_sources_doc() -> None:
    sources = (ROOT / "docs" / "sources.md").read_text()
    for key, url in SOURCE_URLS.items():
        assert url in sources, key
    used = {c.source for c in CODES.values()}
    assert used - {"own"} <= set(SOURCE_URLS)


def test_attribution_and_disclaimer() -> None:
    readme = (ROOT / "README.md").read_text()
    assert "Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com)." in readme
    assert "Engineering checklist, not legal advice." in readme
    lic = (ROOT / "LICENSE").read_text()
    assert lic.startswith("MIT License") and "Copyright (c) 2026 Banrox Inc." in lic
    assert "not the US open-banking company Plaid" in readme


def test_citation_and_pyproject_agree() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    cff = (ROOT / "CITATION.cff").read_text()
    version = pyproject["project"]["version"]
    assert f"version: {version}" in cff
    assert "title: vendor-blast" in cff
    assert 'orcid: "https://orcid.org/0009-0005-9105-2459"' in cff
    assert version in (ROOT / "CHANGELOG.md").read_text()
    from vendorblast import __version__

    assert __version__ == version


def test_readme_lists_every_command() -> None:
    readme = (ROOT / "README.md").read_text()
    for cmd in ("blast", "hunt", "fields", "pseudo", "offboard", "pack", "codes"):
        assert f"| `{cmd}` |" in readme, cmd
