from __future__ import annotations

import csv
import io

import pytest

from vendorblast import synth
from vendorblast.fields import assess_feeds, k_anonymity, suppression_options
from vendorblast.model import InputError, incident_from_dict

from .conftest import BASE_VENDOR, inv_from


def _rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


def test_example_tiers_with_samples(inv, inc) -> None:  # type: ignore[no-untyped-def]
    samples = {"cxp-members": _rows(synth.members_sample()), "cxp-segments": _rows(synth.segments_sample())}
    findings, scores = assess_feeds(inv, inc, samples)
    tiers = {s.feed: s.tier for s in scores}
    assert tiers == {"cxp-members": "high", "cxp-segments": "low", "cxp-events": "low"}
    codes = {(f.code, f.subject.split()[0]) for f in findings}
    assert ("FD-CONTACT", "cxp-members") in codes
    assert ("FD-PSEUDO-UNKEYED", "cxp-members") in codes
    assert ("FD-QUASI", "cxp-members") in codes
    assert ("FD-QUASI", "cxp-segments") not in codes
    assert ("FD-LOW", "cxp-segments") in codes
    assert ("FD-CACHE", "cxp-segments") in codes
    assert ("FD-CACHE", "cxp-events") not in codes
    assert ("FD-FORMER", "cxp-members") in codes
    assert ("FD-PSEUDO-REVIEW", "cxp-events") in codes
    # oldmail is not the breached vendor.
    assert "oldmail-list" not in tiers


def test_quasi_without_sample_uses_granularity(inv, inc) -> None:  # type: ignore[no-untyped-def]
    findings, _ = assess_feeds(inv, inc, {})
    q = [f for f in findings if f.code == "FD-QUASI"]
    assert [f.subject.split()[0] for f in q] == ["cxp-members"]
    assert "birth_date" in q[0].detail


def test_sample_missing_columns(inv, inc) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(InputError, match="missing columns"):
        assess_feeds(inv, inc, {"cxp-members": [{"birth_date": "x"}]})


def test_cache_only_scope() -> None:
    text = (
        BASE_VENDOR
        + '[[feed]]\nid="a"\nvendor="v"\ncacheable=true\n[[feed.field]]\nname="g"\nclass="quasi"\n'
        + '[[feed]]\nid="b"\nvendor="v"\n[[feed.field]]\nname="g"\nclass="quasi"\n'
    )
    inv = inv_from(text)
    inc = incident_from_dict(
        {
            "incident": {
                "vendor": "v",
                "compromise_start": "2026-11-13T00:00:00+00:00",
                "categories": ["cache"],
            }
        }
    )
    _, scores = assess_feeds(inv, inc)
    assert [s.feed for s in scores] == ["a"]


def test_hashed_email_is_unkeyed_but_not_enumerable() -> None:
    inv = inv_from(
        BASE_VENDOR
        + '[[feed]]\nid="a"\nvendor="v"\n[[feed.field]]\nname="em"\nclass="contact"\ntransform="hash"\n'
    )
    findings, scores = assess_feeds(inv, None)
    f = next(f for f in findings if f.code == "FD-PSEUDO-UNKEYED")
    assert f.severity == "medium" and "guessable" in f.detail
    assert scores[0].tier == "medium"
    assert "FD-CONTACT" not in {x.code for x in findings}


def test_large_space_still_flagged_with_time() -> None:
    inv = inv_from(
        BASE_VENDOR
        + '[[feed]]\nid="a"\nvendor="v"\n[[feed.field]]\nname="n"\nclass="pseudonym"\ntransform="hash"\n'
        + 'domain="digits:16"\n'
    )
    findings, _ = assess_feeds(inv, None, hash_rate=1e10)
    f = next(f for f in findings if f.code == "FD-PSEUDO-UNKEYED")
    assert f.severity == "high"
    assert "days" in f.detail or "hours" in f.detail


def test_k_anonymity_basics() -> None:
    rows = [{"a": "1", "b": "x"}] * 5 + [{"a": "2", "b": "y"}] * 2 + [{"a": "3", "b": "z"}]
    k = k_anonymity(rows, ["a", "b"], threshold=5)
    assert (k.rows, k.k_min, k.unique, k.below, k.classes) == (8, 1, 1, 3, 3)
    assert k.unique_share == pytest.approx(1 / 8)
    assert k_anonymity([], ["a"]).rows == 0


def test_suppression_finds_the_field_to_drop() -> None:
    rows = [{"age": str(20 + i % 3), "zip": f"{i:05d}", "g": "FM"[i % 2]} for i in range(300)]
    opts = suppression_options(rows, ["age", "zip", "g"], threshold=5)
    assert "zip" not in opts[0].columns
    assert opts[0].k_min >= 5
