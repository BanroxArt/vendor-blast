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


def test_wording_follows_the_sources() -> None:
    readme = re.sub(r"\s+", " ", (ROOT / "README.md").read_text())
    sources = re.sub(r"\s+", " ", (ROOT / "docs" / "sources.md").read_text())
    # MUFG Bank, Ltd.: 6.5 million confirmed on 18 November; 50,000 only in the 30 November follow-up.
    assert "MUFG Bank, Ltd." in readme
    assert "reported a confirmed leak of about 6.5 million records" in readme
    assert "reports a possible additional leak of about 50,000 customer management numbers" in readme
    assert "appears only in this follow-up" in sources
    # Money Forward: an addendum, covering both companies.
    assert "added a 30 November addendum" in readme and "Money Forward X Co., Ltd." in readme
    # PLAID's counts overlap and are not summed.
    assert "do not add up" in readme and "must not be added" in sources
    # The status page and the stolen keys.
    assert "19 November, 11:08 JST" in readme and "still listed as unresolved" in readme
    assert "As of 9 December 2026 (PT) the incident is still unresolved" in readme
    assert "2 December, 20:19 JST" in readme
    # FD-CACHE: the cache cannot be told apart, so cacheable feeds are "possibly leaked".
    assert "every cacheable feed counts as possibly leaked (`FD-CACHE`)" in readme
    assert "counts as leaked (`FD-CACHE`)" not in readme
    assert "None of the notices we read says the keys were used" in readme
    assert "15 November 2026, 16:01 JST" in sources and "20:52" not in sources
