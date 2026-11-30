from __future__ import annotations

from datetime import date

from vendorblast.offboard import assess_offboarding

from .conftest import inv_from


def test_example_offboarding(inv) -> None:  # type: ignore[no-untyped-def]
    fs = assess_offboarding(inv)
    got = {(f.code, f.subject) for f in fs}
    assert ("OB-NODELETE", "oldmail") in got
    assert ("OB-LIVECRED", "oldmail") in got
    assert ("OB-FEED-ACTIVE", "oldmail") in got
    assert ("OB-CONTRACT", "oldmail") in got
    assert not any(s == "survey" for _, s in got)
    nd = next(f for f in fs if f.code == "OB-NODELETE")
    assert nd.evidence["days_since_end"] == (date(2026, 11, 18) - date(2025, 6, 30)).days


def test_confirmed_without_evidence_is_medium() -> None:
    inv = inv_from(
        '[[vendor]]\nid="x"\nstatus="ended"\nended=2026-01-01\ndeletion_confirmed=2026-02-01\n'
        "deletion_clause=true\n"
    )
    fs = assess_offboarding(inv, date(2026, 11, 30))
    assert [(f.code, f.severity) for f in fs] == [("OB-NODELETE", "medium")]


def test_active_vendor_only_contract_check() -> None:
    inv = inv_from('[[vendor]]\nid="x"\n')
    fs = assess_offboarding(inv)
    assert [f.code for f in fs] == ["OB-CONTRACT"]
