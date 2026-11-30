"""Is a pseudonym you sent to a vendor actually a pseudonym?

A "transformed" identifier is only as strong as the transform. An unkeyed hash (MD5, SHA-1,
SHA-256 of the raw number) of a 10-digit customer number is a lookup table away from the
number: 10^10 SHA-256 digests is minutes on one GPU. NIST IR 8053 tells the New York taxi
medallion story for exactly this reason. A keyed hash (HMAC with a key that never left you), a
random token, or encryption with a held key are the transforms that survive the vendor being
breached.

Two checks, both offline:

- known-pair test: you supply pairs of (original, pseudonym) from your own system. If any
  common unkeyed construction reproduces the pseudonym, the transform is unkeyed, whatever the
  design document says. This is fast and needs no enumeration.
- enumeration: for small declared spaces (up to `max_space`), hash every candidate and count
  how many pseudonyms come back. Use it on synthetic data to show the size of the problem.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass

ALGORITHMS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b", "blake2s")

# Common ways an identifier is normalised before hashing.
_NORMALISERS: dict[str, Callable[[str], str]] = {
    "raw": lambda s: s,
    "strip": lambda s: s.strip(),
    "lower": lambda s: s.strip().lower(),
    "upper": lambda s: s.strip().upper(),
    "digits": lambda s: re.sub(r"\D", "", s),
    "nolead0": lambda s: s.strip().lstrip("0") or "0",
}


def _encodings(digest: bytes) -> dict[str, str]:
    return {
        "hex": digest.hex(),
        "HEX": digest.hex().upper(),
        "b64": base64.b64encode(digest).decode(),
        "b64url": base64.urlsafe_b64encode(digest).decode().rstrip("="),
    }


def _digest(alg: str, data: bytes) -> bytes:
    return hashlib.new(alg, data).digest()


@dataclass(frozen=True)
class Construction:
    algorithm: str
    normaliser: str
    encoding: str
    prefix: str = ""
    suffix: str = ""
    truncate: int = 0  # leading characters kept, 0 for all

    def apply(self, original: str) -> str:
        data = (self.prefix + _NORMALISERS[self.normaliser](original) + self.suffix).encode()
        out = _encodings(_digest(self.algorithm, data))[self.encoding]
        return out[: self.truncate] if self.truncate else out

    def describe(self) -> str:
        parts = [self.algorithm, self.normaliser, self.encoding]
        if self.prefix or self.suffix:
            parts.append("constant salt")
        if self.truncate:
            parts.append(f"first {self.truncate} chars")
        return " / ".join(parts)


def find_construction(
    pairs: Sequence[tuple[str, str]], salts: Sequence[str] = (), min_pairs: int = 3
) -> Construction | None:
    """Return the unkeyed construction that maps every pair, or None.

    A match on at least `min_pairs` pairs (or all of them, if fewer were given) with no
    mismatch is required; one coincidental match on a truncated digest is not proof.
    """
    usable = [(o, p.strip()) for o, p in pairs if o.strip() and p.strip()]
    if not usable:
        return None
    need = min(len(usable), max(1, min_pairs))
    o0, p0 = usable[0]
    affixes: list[tuple[str, str]] = [("", "")]
    for s in salts:
        affixes += [(s, ""), ("", s)]
    for alg in ALGORITHMS:
        for norm in _NORMALISERS:
            for pre, suf in affixes:
                data = (pre + _NORMALISERS[norm](o0) + suf).encode()
                enc = _encodings(_digest(alg, data))
                for name, value in enc.items():
                    trunc = 0
                    if value == p0:
                        trunc = 0
                    elif len(p0) >= 8 and value.startswith(p0):
                        trunc = len(p0)
                    else:
                        continue
                    cand = Construction(alg, norm, name, pre, suf, trunc)
                    ok = sum(1 for o, p in usable[:need] if cand.apply(o) == p)
                    if ok == need and all(cand.apply(o) == p for o, p in usable):
                        return cand
    return None


_DOMAIN = re.compile(r"^(digits|alnum|hex|alpha):(\d+)(?:-(\d+))?$")


def domain_size(domain: str) -> int | None:
    """Number of possible originals for a declared domain such as "digits:10" or "alnum:6-8".

    Returns None for open domains (email addresses, names). Those are not enumerable, but they
    are guessable from leaked lists, which is usually worse.
    """
    m = _DOMAIN.match(domain.strip().lower())
    if not m:
        return None
    base = {"digits": 10, "hex": 16, "alpha": 26, "alnum": 36}[m.group(1)]
    lo = int(m.group(2))
    hi = int(m.group(3) or lo)
    if hi < lo or hi > 64:
        return None
    return int(sum(base**n for n in range(lo, hi + 1)))


def enumeration_seconds(space: int, rate_per_s: float) -> float:
    return space / rate_per_s if rate_per_s > 0 else math.inf


def human_seconds(s: float) -> str:
    if math.isinf(s):
        return "never"
    for unit, size in (("years", 31_557_600), ("days", 86_400), ("hours", 3_600), ("minutes", 60)):
        if s >= size:
            return f"{s / size:.1f} {unit}"
    if s < 1:
        return "under a second"
    return f"{s:.1f} seconds"


def iter_domain(domain: str) -> Iterator[str]:
    m = _DOMAIN.match(domain.strip().lower())
    if not m:
        raise ValueError(f"not an enumerable domain: {domain!r}")
    alphabet = {
        "digits": "0123456789",
        "hex": "0123456789abcdef",
        "alpha": "abcdefghijklmnopqrstuvwxyz",
        "alnum": "0123456789abcdefghijklmnopqrstuvwxyz",
    }[m.group(1)]
    lo = int(m.group(2))
    hi = int(m.group(3) or lo)
    if m.group(1) == "digits":
        for n in range(lo, hi + 1):
            for i in range(10**n):
                yield str(i).zfill(n)
        return
    import itertools

    for n in range(lo, hi + 1):
        for t in itertools.product(alphabet, repeat=n):
            yield "".join(t)


@dataclass(frozen=True)
class EnumResult:
    tried: int
    recovered: dict[str, str]  # pseudonym -> original
    total: int


def enumerate_reverse(
    pseudonyms: Iterable[str], construction: Construction, domain: str, max_space: int = 10_000_000
) -> EnumResult:
    """Hash every candidate in the domain and recover the pseudonyms that match.

    Refuses spaces above `max_space`; the point is to demonstrate on synthetic data, and
    `domain_size` plus `enumeration_seconds` covers the large cases.
    """
    size = domain_size(domain)
    if size is None or size > max_space:
        raise ValueError(f"domain {domain!r} is larger than max_space ({max_space}) or open")
    targets = {p.strip() for p in pseudonyms if p.strip()}
    found: dict[str, str] = {}
    tried = 0
    for cand in iter_domain(domain):
        tried += 1
        h = construction.apply(cand)
        if h in targets and h not in found:
            found[h] = cand
            if len(found) == len(targets):
                break
    return EnumResult(tried, found, len(targets))


def keyed_reference(key: bytes, original: str) -> str:
    """HMAC-SHA-256, hex. The construction this package recommends, for tests and examples."""
    import hmac

    return hmac.new(key, original.encode(), hashlib.sha256).hexdigest()
