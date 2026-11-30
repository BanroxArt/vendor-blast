from __future__ import annotations

import tomllib

import pytest

from vendorblast.model import InputError, incident_from_dict, inventory_from_dict, iter_events, parse_ts

from .conftest import BASE_VENDOR, inv_from


def test_naive_timestamp_is_refused() -> None:
    with pytest.raises(InputError, match="no UTC offset"):
        parse_ts("2026-11-13T08:59:00", "x")


def test_z_suffix_is_utc() -> None:
    t = parse_ts("2026-11-12T23:59:00Z", "x")
    assert t.utcoffset() is not None and t.utcoffset().total_seconds() == 0  # type: ignore[union-attr]


def test_jst_and_utc_compare_correctly() -> None:
    assert parse_ts("2026-11-13T08:59:00+09:00", "a") == parse_ts("2026-11-12T23:59:00Z", "b")


def test_inventory_loads(inv) -> None:  # type: ignore[no-untyped-def]
    assert set(inv.vendors) == {"cxp", "oldmail", "survey"}
    assert len(inv.credentials) == 7
    assert inv.vendors["oldmail"].status == "ended"
    idx = inv.label_index()
    c = inv.credentials[0]
    assert idx[c.id] is c and idx[c.fingerprint] is c


@pytest.mark.parametrize(
    "extra, msg",
    [
        ('[[credential]]\nid="a"\nvendor="nope"\nservice="s"\n', "unknown vendor"),
        ('[[credential]]\nid="a"\nvendor="v"\nservice="s"\nkind="magic"\n', "unknown kind"),
        ('[[credential]]\nid="a"\nvendor="v"\nservice="s"\nfingerprint="xyz"\n', "fingerprint"),
        ('[[credential]]\nid="a"\nvendor="v"\nservice="s"\ncapability="god"\n', "capability"),
        (
            '[[credential]]\nid="a"\nvendor="v"\nservice="s"\n[[credential]]\nid="a"\nvendor="v"\nservice="s"\n',
            "duplicate",
        ),
        ('[[feed]]\nid="f"\nvendor="v"\n[[feed.field]]\nname="x"\nclass="secret"\n', "unknown class"),
        (
            '[[feed]]\nid="f"\nvendor="v"\n[[feed.field]]\nname="x"\nclass="quasi"\ntransform="rot13"\n',
            "unknown transform",
        ),
        ('[[feed]]\nid="f"\nvendor="v"\nrecords=-1\n', "non-negative"),
    ],
)
def test_inventory_errors(extra: str, msg: str) -> None:
    with pytest.raises(InputError, match=msg):
        inv_from(BASE_VENDOR + extra)


def test_bad_egress_network() -> None:
    with pytest.raises(InputError, match="bad network"):
        inv_from(BASE_VENDOR.replace("192.0.2.0/28", "not-a-net"))


def test_incident_order_checked() -> None:
    raw = tomllib.loads(
        '[incident]\nvendor="v"\ncompromise_start="2026-11-13T01:00:00+09:00"\n'
        'detected="2026-11-12T01:00:00+09:00"\n'
    )
    with pytest.raises(InputError, match="earlier than compromise_start"):
        incident_from_dict(raw)


def test_incident_unknown_category() -> None:
    raw = tomllib.loads(
        '[incident]\nvendor="v"\ncompromise_start="2026-11-13T01:00:00+09:00"\ncategories=["everything"]\n'
    )
    with pytest.raises(InputError, match="unknown"):
        incident_from_dict(raw)


def test_events_parse_and_normalise() -> None:
    lines = [
        '{"ts":"2026-11-13T00:00:00Z","credential":"ABCDABCDABCDABCD","src":"203.0.113.7","outcome":"403"}',
        "# comment",
        "",
        '{"ts":"2026-11-13T00:01:00Z","credential":"label-1","outcome":"success"}',
    ]
    evs = list(iter_events(lines))
    assert evs[0].credential == "abcdabcdabcdabcd"
    assert evs[0].outcome == "denied"
    assert evs[1].outcome == "ok" and evs[1].src is None
    assert evs[1].line == 4


@pytest.mark.parametrize(
    "line, msg",
    [
        ("not json", "not JSON"),
        ("[1]", "JSON object"),
        ('{"ts":"2026-11-13T00:00:00Z"}', "credential"),
        ('{"ts":"2026-11-13T00:00:00","credential":"a"}', "UTC offset"),
        ('{"ts":"2026-11-13T00:00:00Z","credential":"a","src":"999.1.1.1"}', "bad address"),
        ('{"ts":"2026-11-13T00:00:00Z","credential":"a","outcome":"maybe"}', "unknown outcome"),
        ('{"ts":"2026-11-13T00:00:00Z","credential":"a","records":true}', "records"),
    ],
)
def test_event_errors(line: str, msg: str) -> None:
    with pytest.raises(InputError, match=msg):
        list(iter_events([line]))


def test_inventory_needs_table_arrays() -> None:
    with pytest.raises(InputError, match="array of tables"):
        inventory_from_dict({"vendor": "x"})
