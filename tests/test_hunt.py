from __future__ import annotations

import json
import math
from datetime import timedelta

import pytest

from vendorblast import synth
from vendorblast.hunt import action_kind, hunt, poisson_sf
from vendorblast.model import incident_from_dict, iter_events

from .conftest import BASE_VENDOR, inv_from


def _by(result):  # type: ignore[no-untyped-def]
    out: dict[tuple[str, str], object] = {}
    for f in result.findings:
        out[(f.code, f.subject.split()[0])] = f
    return out


def test_example_hunt(inv, inc, events) -> None:  # type: ignore[no-untyped-def]
    r = hunt(inv, inc, events)
    got = _by(r)
    assert ("HU-DARK", "cxp-mail-key") in got
    assert ("HU-OFFNET", "cxp-dwh-sa") in got  # before dark, off network
    assert ("HU-DARK", "cxp-dwh-sa") not in got
    assert ("HU-WRITE", "cxp-mail-key") in got
    assert ("HU-POSTREVOKE-OK", "cxp-crm-oauth") in got
    assert ("HU-POSTREVOKE-DENIED", "cxp-crm-oauth") in got
    assert ("HU-POSTREVOKE-DENIED", "cxp-sms-key") in got
    assert ("HU-VOLUME", "cxp-mail-key") in got
    assert ("HU-UNINVENTORIED", "unlisted-key-label") in got
    # Denied after revocation from off network is escalated to high.
    assert got[("HU-POSTREVOKE-DENIED", "cxp-sms-key")].severity == "high"  # type: ignore[attr-defined]
    # Vendor baseline traffic never fires anything.
    assert all(
        "192.0.2." not in json.dumps(f.evidence["sources"]) for f in r.findings if "sources" in f.evidence
    )
    assert r.first_suspicious is not None
    assert r.first_suspicious == synth.T0 + timedelta(hours=3)
    assert r.exposed_seen == 5


def test_no_attack_no_findings(inv, inc) -> None:  # type: ignore[no-untyped-def]
    evs = list(iter_events(synth.logs(attack=False)))
    r = hunt(inv, inc, evs)
    assert r.findings == []
    assert r.first_suspicious is None


def test_times_are_shown_in_incident_offset(inv, inc, events) -> None:  # type: ignore[no-untyped-def]
    r = hunt(inv, inc, events)
    f = next(f for f in r.findings if f.code == "HU-DARK")
    assert str(f.evidence["first"]).endswith("+09:00")


def _mini(egress: bool = True):  # type: ignore[no-untyped-def]
    text = BASE_VENDOR if egress else BASE_VENDOR.replace('egress = ["192.0.2.0/28"]\n', "")
    text += '[[credential]]\nid="k"\nvendor="v"\nservice="mail"\nissuer="c"\n'
    text += 'revoked_at="2026-11-13T05:00:00+00:00"\n'
    inv = inv_from(text)
    inc = incident_from_dict(
        {
            "incident": {
                "vendor": "v",
                "compromise_start": "2026-11-13T00:00:00+00:00",
                "vendor_dark": "2026-11-13T02:00:00+00:00",
                "grace_minutes": 10,
            }
        }
    )
    return inv, inc


def _line(ts: str, src: str = "192.0.2.3", action: str = "mail.send", outcome: str = "ok") -> str:
    return json.dumps({"ts": ts, "credential": "k", "src": src, "action": action, "outcome": outcome})


def test_grace_on_dark_and_revocation() -> None:
    inv, inc = _mini()
    lines = [
        _line("2026-11-13T02:05:00Z"),  # inside dark grace
        _line("2026-11-13T02:11:00Z"),  # after grace: dark
        _line("2026-11-13T05:05:00Z"),  # inside revocation grace: dark only
        _line("2026-11-13T05:11:00Z"),  # post-revoke ok
    ]
    r = hunt(inv, inc, iter_events(lines))
    got = _by(r)
    assert got[("HU-DARK", "k")].evidence["calls"] == 3  # type: ignore[attr-defined]
    assert got[("HU-POSTREVOKE-OK", "k")].evidence["calls"] == 1  # type: ignore[attr-defined]
    assert ("HU-OFFNET", "k") not in got


def test_write_from_vendor_network_before_dark_is_normal() -> None:
    inv, inc = _mini()
    r = hunt(inv, inc, iter_events([_line("2026-11-13T01:00:00Z", action="campaign.send")]))
    assert r.findings == []


def test_write_without_egress_ranges_is_reported_lower() -> None:
    inv, inc = _mini(egress=False)
    r = hunt(inv, inc, iter_events([_line("2026-11-13T01:00:00Z", action="campaign.send")]))
    got = _by(r)
    assert got[("HU-WRITE", "k")].severity == "medium"  # type: ignore[attr-defined]


def test_missing_source_counts_as_off_network() -> None:
    inv, inc = _mini()
    line = json.dumps({"ts": "2026-11-13T01:00:00Z", "credential": "k", "action": "list"})
    r = hunt(inv, inc, iter_events([line]))
    assert ("HU-OFFNET", "k") in _by(r)


def test_events_before_baseline_are_ignored() -> None:
    inv, inc = _mini()
    r = hunt(inv, inc, iter_events([_line("2026-10-01T00:00:00Z", src="203.0.113.9")]))
    assert r.findings == [] and r.events_in_window == 0


def test_action_kind() -> None:
    assert action_kind("campaign.send") == "write"
    assert action_kind("contacts.export") == "write"
    assert action_kind("contacts.list") == "read"
    assert action_kind("") == "read"
    assert action_kind("sender.get") == "read"  # "sender" is not "send"


@pytest.mark.parametrize("k, lam", [(0, 3.0), (1, 0.5), (3, 3.0), (10, 3.0), (40, 3.0)])
def test_poisson_sf_matches_direct_sum(k: int, lam: float) -> None:
    direct = 1.0 - sum(math.exp(-lam) * lam**j / math.factorial(j) for j in range(k))
    got = poisson_sf(k, lam)
    if direct > 1e-12:
        assert got == pytest.approx(direct, rel=1e-9, abs=1e-15)
    else:
        assert 0 <= got < 1e-12


@pytest.mark.parametrize("k, lam", [(60, 20), (120, 3), (400, 50)])
def test_poisson_sf_far_tail_matches_exact_sum(k: int, lam: int) -> None:
    from fractions import Fraction

    exact = sum(Fraction(lam**j, math.factorial(j)) for j in range(k, k + 600))
    expected = float(exact * Fraction(math.exp(-lam)))
    assert poisson_sf(k, float(lam)) == pytest.approx(expected, rel=1e-9)


def test_poisson_sf_edges() -> None:
    assert poisson_sf(0, 5.0) == 1.0
    assert poisson_sf(3, 0.0) == 0.0
    assert 0 < poisson_sf(10_000, 3.0) < 1e-300 or poisson_sf(10_000, 3.0) == 0.0
