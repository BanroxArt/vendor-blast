from __future__ import annotations

import base64
import hashlib

import pytest

from vendorblast import synth
from vendorblast.pseudo import (
    Construction,
    domain_size,
    enumerate_reverse,
    find_construction,
    human_seconds,
    iter_domain,
    keyed_reference,
)

IDS = ["0012345", "9876543", "5550100", "0000042"]


def test_detects_plain_sha256() -> None:
    pairs = [(i, hashlib.sha256(i.encode()).hexdigest()) for i in IDS]
    c = find_construction(pairs)
    assert c is not None and (c.algorithm, c.normaliser, c.encoding) == ("sha256", "raw", "hex")


def test_detects_md5_upper_without_leading_zeros() -> None:
    pairs = [(i, hashlib.md5((i.lstrip("0") or "0").encode()).hexdigest().upper()) for i in IDS]
    c = find_construction(pairs)
    assert c is not None and c.algorithm == "md5" and c.encoding == "HEX" and c.normaliser == "nolead0"


def test_detects_base64_sha1_and_truncation() -> None:
    pairs = [(i, base64.b64encode(hashlib.sha1(i.encode()).digest()).decode()) for i in IDS]
    c = find_construction(pairs)
    assert c is not None and c.algorithm == "sha1" and c.encoding == "b64"
    trunc = [(i, hashlib.sha256(i.encode()).hexdigest()[:16]) for i in IDS]
    t = find_construction(trunc)
    assert t is not None and t.truncate == 16


def test_known_constant_salt() -> None:
    pairs = [(i, hashlib.sha256(("bank-2019" + i).encode()).hexdigest()) for i in IDS]
    assert find_construction(pairs) is None
    c = find_construction(pairs, salts=["bank-2019"])
    assert c is not None and c.prefix == "bank-2019"


def test_hmac_is_not_reproduced() -> None:
    key = b"k" * 32
    pairs = [(i, keyed_reference(key, i)) for i in IDS]
    assert find_construction(pairs) is None


def test_one_mismatch_rejects() -> None:
    pairs = [(i, hashlib.sha256(i.encode()).hexdigest()) for i in IDS]
    pairs[-1] = (pairs[-1][0], "0" * 64)
    assert find_construction(pairs) is None


def test_empty_pairs() -> None:
    assert find_construction([]) is None
    assert find_construction([("", "")]) is None


def test_domain_size() -> None:
    assert domain_size("digits:7") == 10**7
    assert domain_size("digits:2-3") == 100 + 1000
    assert domain_size("alnum:2") == 36**2
    assert domain_size("email") is None
    assert domain_size("digits:9-3") is None


def test_iter_domain_order_and_size() -> None:
    vals = list(iter_domain("digits:2"))
    assert vals[0] == "00" and vals[-1] == "99" and len(vals) == 100
    assert len(list(iter_domain("hex:2"))) == 256
    with pytest.raises(ValueError):
        list(iter_domain("email"))


def test_enumeration_recovers_synthetic_pseudonyms() -> None:
    c = Construction("sha256", "raw", "hex")
    originals = ["00042", "31337", "99999"]
    res = enumerate_reverse([c.apply(o) for o in originals], c, "digits:5")
    assert sorted(res.recovered.values()) == sorted(originals)
    assert res.total == 3 and res.tried <= 100_000


def test_enumeration_refuses_large_spaces() -> None:
    c = Construction("sha256", "raw", "hex")
    with pytest.raises(ValueError):
        enumerate_reverse(["x"], c, "digits:12")


def test_synth_pairs_are_unkeyed_sha256() -> None:
    import csv
    import io

    rows = list(csv.DictReader(io.StringIO(synth.pairs(10))))
    c = find_construction([(r["original"], r["pseudonym"]) for r in rows])
    assert c is not None and c.algorithm == "sha256"


def test_human_seconds() -> None:
    assert human_seconds(0.2) == "under a second"
    assert human_seconds(90) == "1.5 minutes"
    assert human_seconds(2 * 86_400) == "2.0 days"
    assert human_seconds(float("inf")) == "never"
