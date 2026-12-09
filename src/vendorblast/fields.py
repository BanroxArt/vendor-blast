"""What the vendor held about your customers, and how much harm each feed can do.

The KARTE client notices make the point on their own: MUFG Bank reported gender, age and
region records, and, as a possible additional leak, transformed customer management numbers;
Money Forward reported internal identifiers and email addresses. This
module scores each feed you send to a vendor by the classes of field in it, measures how well a
quasi-identifier set hides people on a sample (k-anonymity), and checks pseudonyms.
"""

from __future__ import annotations

import csv
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from .codes import CODES, bump
from .model import Feed, Finding, Incident, InputError, Inventory
from .pseudo import domain_size, enumeration_seconds, human_seconds

TIERS = ("low", "medium", "high")
_STRONG = frozenset({"hmac", "token", "encrypted"})
_FINE_QUASI = ("full date", "date", "day", "postcode", "zip", "address", "exact")


@dataclass(frozen=True)
class KResult:
    columns: tuple[str, ...]
    rows: int
    k_min: int
    unique: int  # records in a class of size 1
    below: int  # records in classes smaller than the threshold
    classes: int

    @property
    def unique_share(self) -> float:
        return self.unique / self.rows if self.rows else 0.0


def k_anonymity(rows: Iterable[dict[str, str]], columns: Sequence[str], threshold: int = 5) -> KResult:
    """Equivalence classes over `columns`. Empty cells are their own value, not a wildcard."""
    counts: Counter[tuple[str, ...]] = Counter()
    n = 0
    for row in rows:
        counts[tuple((row.get(c) or "").strip() for c in columns)] += 1
        n += 1
    if not counts:
        return KResult(tuple(columns), 0, 0, 0, 0, 0)
    k_min = min(counts.values())
    unique = sum(v for v in counts.values() if v == 1)
    below = sum(v for v in counts.values() if v < threshold)
    return KResult(tuple(columns), n, k_min, unique, below, len(counts))


def suppression_options(
    rows: Sequence[dict[str, str]], columns: Sequence[str], threshold: int = 5
) -> list[KResult]:
    """k for every subset with one or two columns dropped, best first.

    Answers the practical question: which field do we stop sending to get above the threshold.
    """
    out: list[KResult] = []
    cols = list(columns)
    for drop in (1, 2):
        if len(cols) - drop < 1:
            break
        for keep in combinations(cols, len(cols) - drop):
            out.append(k_anonymity(rows, keep, threshold))
    out.sort(key=lambda r: (r.below, -r.k_min, -len(r.columns)))
    return out


def read_sample(path: Path) -> list[dict[str, str]]:
    try:
        with path.open(newline="", encoding="utf-8") as fh:
            return [dict(r) for r in csv.DictReader(fh)]
    except OSError as exc:
        raise InputError(f"{path}: {exc.strerror}") from exc
    except csv.Error as exc:
        raise InputError(f"{path}: {exc}") from exc


@dataclass(frozen=True)
class FeedScore:
    feed: str
    vendor: str
    dataset: str
    tier: str
    records: int
    classes: tuple[str, ...]
    leaked: bool


def _feed_leaked(feed: Feed, inc: Incident | None) -> bool:
    if inc is None:
        return True
    if feed.vendor != inc.vendor:
        return False
    if not inc.categories:
        return True
    if inc.categories & {"linked", "analytics"}:
        return True
    return "cache" in inc.categories and feed.cacheable


def assess_feeds(
    inv: Inventory,
    inc: Incident | None,
    samples: dict[str, list[dict[str, str]]] | None = None,
    *,
    k_threshold: int = 5,
    hash_rate: float = 1e9,
) -> tuple[list[Finding], list[FeedScore]]:
    """Findings and a harm tier for each feed in scope.

    `samples` maps a feed id to rows of a synthetic or internal sample with the feed's quasi
    columns, used for k-anonymity. Without a sample, three or more quasi fields with at least
    one fine-grained one (full date of birth, postcode) is reported as likely unique.
    """
    samples = samples or {}
    findings: list[Finding] = []
    scores: list[FeedScore] = []
    for feed in inv.feeds:
        leaked = _feed_leaked(feed, inc)
        if not leaked:
            continue
        subject = f"{feed.id} ({feed.vendor}: {feed.dataset})"
        ev: dict[str, object] = {"records": feed.records}
        tier = 0
        classes = {f.cls for f in feed.fields}
        direct = [f.name for f in feed.fields if f.cls == "direct" and f.transform not in _STRONG | {"hash"}]
        contact = [
            f.name for f in feed.fields if f.cls == "contact" and f.transform not in _STRONG | {"hash"}
        ]
        fin = [f.name for f in feed.fields if f.cls == "financial" and f.transform not in _STRONG]
        if direct:
            findings.append(_f("FD-DIRECT", subject, "fields: " + ", ".join(direct), ev))
            tier = 2
        if contact:
            findings.append(_f("FD-CONTACT", subject, "fields: " + ", ".join(contact), ev))
            tier = 2
        if fin:
            findings.append(_f("FD-FINANCIAL", subject, "fields: " + ", ".join(fin), ev))
            tier = 2

        for f in feed.fields:
            if f.transform == "hash" or (f.cls == "pseudonym" and f.transform in ("unknown", "none")):
                size = domain_size(f.domain) if f.domain else None
                if f.transform == "hash" and size is not None:
                    secs = enumeration_seconds(size, hash_rate)
                    findings.append(
                        _f(
                            "FD-PSEUDO-UNKEYED",
                            subject,
                            f"{f.name}: unkeyed hash over {f.domain} ({size:.3g} values); "
                            f"time to enumerate at {hash_rate:.0e} hashes/s: {human_seconds(secs)}",
                            dict(ev, field=f.name, space=size, seconds=secs),
                        )
                    )
                    tier = max(tier, 2 if f.cls in ("direct", "contact") else 1)
                elif f.transform == "hash" and f.cls in ("contact", "direct"):
                    findings.append(
                        _f(
                            "FD-PSEUDO-UNKEYED",
                            subject,
                            f"{f.name}: unkeyed hash of an open but guessable value (emails, phone "
                            "numbers and names are matched against lists, not enumerated)",
                            dict(ev, field=f.name),
                        )
                    )
                    tier = max(tier, 1)
                else:
                    findings.append(
                        _f(
                            "FD-PSEUDO-REVIEW",
                            subject,
                            f"{f.name}: transform '{f.transform}'; run `vblast pseudo` with known pairs",
                            dict(ev, field=f.name),
                        )
                    )
                    tier = max(tier, 1)
            elif f.cls == "pseudonym" and f.transform in _STRONG:
                findings.append(
                    _f(
                        "FD-PSEUDO-REVIEW",
                        subject,
                        f"{f.name}: {f.transform}; confirm the key or token table never reached the vendor",
                        dict(ev, field=f.name),
                    )
                )

        quasi = [f for f in feed.fields if f.cls == "quasi"]
        if quasi:
            names = [f.name for f in quasi]
            rows = samples.get(feed.id)
            if rows:
                missing = [c for c in names if c not in rows[0]]
                if missing:
                    raise InputError(f"sample for {feed.id}: missing columns {missing}")
                kr = k_anonymity(rows, names, k_threshold)
                if kr.k_min < k_threshold:
                    opts = suppression_options(rows, names, k_threshold)
                    best = opts[0] if opts else None
                    hint = ""
                    if best is not None:
                        dropped = sorted(set(names) - set(best.columns))
                        hint = f"; dropping {', '.join(dropped)} gives k = {best.k_min}"
                    findings.append(
                        _f(
                            "FD-QUASI",
                            subject,
                            f"k = {kr.k_min} over {', '.join(names)}; {kr.unique} of {kr.rows} sample "
                            f"rows unique ({kr.unique_share:.1%}){hint}",
                            dict(
                                ev,
                                k_min=kr.k_min,
                                unique=kr.unique,
                                sample_rows=kr.rows,
                                below_threshold=kr.below,
                                columns=names,
                            ),
                        )
                    )
                    tier = max(tier, 1)
            else:
                fine = [f.name for f in quasi if any(w in f.granularity.lower() for w in _FINE_QUASI)]
                if len(quasi) >= 3 and fine:
                    findings.append(
                        _f(
                            "FD-QUASI",
                            subject,
                            f"{len(quasi)} quasi-identifiers with fine-grained {', '.join(fine)}; "
                            "no sample given, likely unique for most people",
                            dict(ev, columns=names),
                        )
                    )
                    tier = max(tier, 1)

        if inc is not None and "cache" in inc.categories and feed.cacheable:
            findings.append(
                _f("FD-CACHE", subject, "cacheable feed; treat every field as possibly leaked", ev)
            )
        if feed.includes_former:
            findings.append(_f("FD-FORMER", subject, "feed includes former customers", ev))
            tier = max(tier, 1)
        if tier == 0:
            findings.append(_f("FD-LOW", subject, "classes: " + ", ".join(sorted(classes)), ev))
        scores.append(
            FeedScore(
                feed.id, feed.vendor, feed.dataset, TIERS[tier], feed.records, tuple(sorted(classes)), leaked
            )
        )
    return findings, scores


def _f(code: str, subject: str, detail: str, ev: dict[str, object]) -> Finding:
    sev = CODES[code].severity
    if code == "FD-PSEUDO-UNKEYED" and "space" not in ev:
        sev = bump(sev, -1)
    return Finding(code, sev, subject, detail, dict(ev))
