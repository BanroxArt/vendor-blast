"""Property tests: readers never raise anything but InputError, and core invariants hold."""

from __future__ import annotations

import contextlib
import json
import tomllib
from datetime import UTC, datetime, timedelta

from hypothesis import given, settings
from hypothesis import strategies as st

from vendorblast.blast import assess, capability
from vendorblast.fields import k_anonymity
from vendorblast.hunt import hunt, poisson_sf
from vendorblast.model import Credential, InputError, incident_from_dict, inventory_from_dict, iter_events
from vendorblast.pseudo import Construction, find_construction

from .conftest import BASE_VENDOR

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20),
    lambda kids: st.lists(kids, max_size=4) | st.dictionaries(st.text(max_size=8), kids, max_size=4),
    max_leaves=12,
)


@given(
    st.dictionaries(
        st.sampled_from(["ts", "credential", "src", "outcome", "records", "action", "x"]),
        json_values,
        max_size=7,
    )
)
@settings(max_examples=300, deadline=None)
def test_event_reader_only_raises_input_error(d: dict[str, object]) -> None:
    with contextlib.suppress(InputError):
        list(iter_events([json.dumps(d)]))


@given(st.text(max_size=200))
@settings(max_examples=200, deadline=None)
def test_event_reader_on_garbage(line: str) -> None:
    with contextlib.suppress(InputError):
        list(iter_events([line]))


@given(st.dictionaries(st.sampled_from(["org", "vendor", "credential", "feed"]), json_values, max_size=4))
@settings(max_examples=300, deadline=None)
def test_inventory_reader_only_raises_input_error(d: dict[str, object]) -> None:
    with contextlib.suppress(InputError):
        inventory_from_dict(d)


@given(
    st.dictionaries(
        st.sampled_from(
            ["vendor", "compromise_start", "detected", "categories", "grace_minutes", "baseline_days"]
        ),
        json_values,
        max_size=6,
    )
)
@settings(max_examples=300, deadline=None)
def test_incident_reader_only_raises_input_error(d: dict[str, object]) -> None:
    with contextlib.suppress(InputError):
        incident_from_dict({"incident": d})


@given(st.lists(st.text(max_size=24), max_size=6))
def test_capability_is_always_a_tier(scopes: list[str]) -> None:
    c = Credential(id="x", vendor="v", service="s", kind="api_key", scopes=tuple(scopes))
    assert capability(c) in ("read", "write", "send", "admin")


@given(
    st.lists(st.tuples(st.sampled_from("ab"), st.sampled_from("xyz")), min_size=1, max_size=60),
    st.integers(1, 10),
)
def test_k_anonymity_invariants(cells: list[tuple[str, str]], threshold: int) -> None:
    rows = [{"p": a, "q": b} for a, b in cells]
    k = k_anonymity(rows, ["p", "q"], threshold)
    assert k.rows == len(rows)
    assert 1 <= k.k_min <= k.rows
    assert k.unique <= k.below or threshold == 1
    assert k.classes <= 6
    # Dropping a column never lowers k.
    assert k_anonymity(rows, ["p"], threshold).k_min >= k.k_min


@given(st.integers(0, 400), st.floats(0.01, 200))
def test_poisson_sf_is_a_probability_and_monotone(k: int, lam: float) -> None:
    a = poisson_sf(k, lam)
    b = poisson_sf(k + 1, lam)
    assert 0.0 <= b <= a <= 1.0


@given(
    st.lists(st.text(alphabet="0123456789", min_size=1, max_size=9), min_size=3, max_size=6, unique=True),
    st.sampled_from(["md5", "sha1", "sha256", "sha512"]),
)
@settings(max_examples=40, deadline=None)
def test_any_plain_hash_is_found(ids: list[str], alg: str) -> None:
    c = Construction(alg, "raw", "hex")
    found = find_construction([(i, c.apply(i)) for i in ids])
    assert found is not None
    assert all(found.apply(i) == c.apply(i) for i in ids)


T0 = datetime(2026, 11, 13, tzinfo=UTC)


@given(
    st.lists(
        st.tuples(
            st.integers(-20 * 24 * 60, 24 * 60 - 1),
            st.sampled_from(["192.0.2.3", "203.0.113.9"]),
            st.sampled_from(["ok", "denied"]),
            st.sampled_from(["list", "send"]),
        ),
        max_size=80,
    )
)
@settings(max_examples=120, deadline=None)
def test_hunt_never_flags_vendor_traffic_before_dark(evs: list[tuple[int, str, str, str]]) -> None:
    inv = inventory_from_dict(
        tomllib.loads(BASE_VENDOR + '[[credential]]\nid="k"\nvendor="v"\nservice="s"\nissuer="c"\n')
    )
    inc = incident_from_dict(
        {
            "incident": {
                "vendor": "v",
                "compromise_start": T0.isoformat(),
                "vendor_dark": (T0 + timedelta(days=1)).isoformat(),
            }
        }
    )
    lines = [
        json.dumps(
            {
                "ts": (T0 + timedelta(minutes=m)).isoformat(),
                "credential": "k",
                "src": ip,
                "outcome": o,
                "action": a,
            }
        )
        for m, ip, o, a in evs
    ]
    r = hunt(inv, inc, iter_events(lines))
    for f in r.findings:
        if f.code == "HU-VOLUME":
            continue
        srcs = set(f.evidence["sources"])  # type: ignore[arg-type]
        if srcs == {"192.0.2.3"}:
            assert f.code == "HU-NEWIP"
    _, queue = assess(inv, inc)
    assert len(queue) == 1
