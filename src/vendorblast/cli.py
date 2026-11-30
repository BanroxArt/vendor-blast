"""Command line: vblast blast | hunt | fields | pseudo | offboard | pack | codes."""

from __future__ import annotations

import argparse
import csv
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from . import __version__
from .blast import assess
from .codes import CODES, SEVERITIES, SOURCES, at_least
from .fields import assess_feeds, read_sample
from .hunt import hunt
from .model import Finding, InputError, Inventory, load_events, load_incident, load_inventory
from .offboard import assess_offboarding
from .pseudo import (
    domain_size,
    enumerate_reverse,
    enumeration_seconds,
    find_construction,
    human_seconds,
)
from .report import Report, build_timeline, render, sha256_file


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=("text", "json", "md"), default="text")
    p.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="info",
        help="hide findings below this severity (also ignored for the exit status)",
    )
    p.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="high",
        help="exit 1 if any shown finding is at or above this severity (default high)",
    )
    p.add_argument("--out", type=Path, help="write the report here instead of stdout")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="vblast",
        description="Response kit for a breach at a vendor that holds your data and your keys. "
        "Reads files only. Engineering checklist, not legal advice.",
    )
    ap.add_argument("--version", action="version", version=f"vendor-blast {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("blast", help="exposed credentials and a ranked revocation queue")
    b.add_argument("--inventory", type=Path, required=True)
    b.add_argument("--incident", type=Path, help="omit for a dry run over every vendor")
    _common(b)

    h = sub.add_parser("hunt", help="downstream logs: use of the vendor's keys after compromise")
    h.add_argument("--inventory", type=Path, required=True)
    h.add_argument("--incident", type=Path, required=True)
    h.add_argument("--logs", type=Path, action="append", required=True, help="JSONL, repeatable")
    h.add_argument("--volume-p", type=float, default=1e-6)
    h.add_argument("--volume-ratio", type=float, default=5.0)
    _common(h)

    f = sub.add_parser("fields", help="harm tier per feed, k-anonymity, pseudonym strength")
    f.add_argument("--inventory", type=Path, required=True)
    f.add_argument("--incident", type=Path)
    f.add_argument(
        "--sample",
        action="append",
        default=[],
        metavar="FEED=CSV",
        help="sample rows with the feed's quasi columns, repeatable",
    )
    f.add_argument("--k", type=int, default=5, help="k-anonymity threshold (default 5)")
    f.add_argument("--hash-rate", type=float, default=1e9, help="attacker hashes per second (default 1e9)")
    _common(f)

    ps = sub.add_parser("pseudo", help="test whether pseudonyms are unkeyed hashes")
    ps.add_argument("--pairs", type=Path, required=True, help="CSV with original,pseudonym columns")
    ps.add_argument("--salt", action="append", default=[], help="constant salt to try, repeatable")
    ps.add_argument("--domain", default="", help="original identifier space, e.g. digits:10")
    ps.add_argument("--hash-rate", type=float, default=1e9)
    ps.add_argument(
        "--enumerate",
        type=Path,
        metavar="CSV",
        help="CSV with a pseudonym column to reverse by enumeration (small domains only)",
    )
    ps.add_argument("--max-space", type=int, default=10_000_000)

    o = sub.add_parser("offboard", help="ended vendors: deletion, live keys, feeds still flowing")
    o.add_argument("--inventory", type=Path, required=True)
    o.add_argument("--today", type=date.fromisoformat)
    _common(o)

    pk = sub.add_parser("pack", help="everything above in one evidence pack")
    pk.add_argument("--inventory", type=Path, required=True)
    pk.add_argument("--incident", type=Path, required=True)
    pk.add_argument("--logs", type=Path, action="append", default=[])
    pk.add_argument("--sample", action="append", default=[], metavar="FEED=CSV")
    pk.add_argument("--k", type=int, default=5)
    pk.add_argument("--hash-rate", type=float, default=1e9)
    pk.add_argument("--today", type=date.fromisoformat)
    _common(pk)

    sub.add_parser("codes", help="list finding codes and their sources")
    return ap


def _samples(specs: Sequence[str], inputs: dict[str, str]) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {}
    for spec in specs:
        if "=" not in spec:
            raise InputError(f"--sample expects FEED=CSV, got {spec!r}")
        feed, path = spec.split("=", 1)
        p = Path(path)
        out[feed.strip()] = read_sample(p)
        inputs[p.name] = sha256_file(p)
    return out


def _filter(r: Report, min_sev: str) -> None:
    r.findings = [f for f in r.findings if at_least(f.severity, min_sev)]


def _emit(r: Report, args: argparse.Namespace) -> int:
    _filter(r, args.min_severity)
    text = render(r, args.format)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 1 if any(at_least(f.severity, args.fail_on) for f in r.findings) else 0


def _inv(args: argparse.Namespace, inputs: dict[str, str]) -> Inventory:
    inputs[args.inventory.name] = sha256_file(args.inventory) if args.inventory.is_file() else ""
    return load_inventory(args.inventory)


def _run(args: argparse.Namespace) -> int:
    inputs: dict[str, str] = {}
    if args.cmd == "codes":
        for code, c in CODES.items():
            print(f"{code:<22} {c.severity:<6} {SOURCES[c.source]:<40.40}  {c.title}")
        return 0

    if args.cmd == "pseudo":
        return _pseudo(args)

    inv = _inv(args, inputs)
    r = Report(inputs=inputs)

    if args.cmd == "offboard":
        r.findings = assess_offboarding(inv, args.today)
        return _emit(r, args)

    inc = None
    if getattr(args, "incident", None):
        inputs[args.incident.name] = sha256_file(args.incident) if args.incident.is_file() else ""
        inc = load_incident(args.incident)
        if inc.vendor not in inv.vendors:
            raise InputError(f"{args.incident}: vendor {inc.vendor!r} is not in the inventory")
        r.incident = inc

    if args.cmd == "blast":
        r.findings, r.queue = assess(inv, inc)
        return _emit(r, args)

    if args.cmd == "fields":
        samples = _samples(args.sample, inputs)
        r.findings, r.feeds = assess_feeds(inv, inc, samples, k_threshold=args.k, hash_rate=args.hash_rate)
        return _emit(r, args)

    assert inc is not None
    findings: list[Finding] = []
    if args.cmd in ("hunt", "pack"):
        events = []
        for p in args.logs:
            inputs[p.name] = sha256_file(p) if p.is_file() else ""
            events.extend(load_events(p))
        events.sort(key=lambda e: e.ts)
        hr = None
        if events or args.cmd == "hunt":
            kw = {}
            if args.cmd == "hunt":
                kw = {"volume_p": args.volume_p, "volume_ratio": args.volume_ratio}
            hr = hunt(inv, inc, events, **kw)
            findings += hr.findings
            r.stats.update(
                events_read=hr.events_read,
                events_in_window=hr.events_in_window,
                exposed_credentials_seen=hr.exposed_seen,
            )
        if args.cmd == "hunt":
            r.findings = findings
            r.timeline = build_timeline(inc, {}, hr.first_suspicious if hr else None)
            return _emit(r, args)
        bf, r.queue = assess(inv, inc)
        samples = _samples(args.sample, inputs)
        ff, r.feeds = assess_feeds(inv, inc, samples, k_threshold=args.k, hash_rate=args.hash_rate)
        of = assess_offboarding(inv, args.today)
        r.findings = bf + findings + ff + of
        revoked = {
            c.id: c.revoked_at for c in inv.credentials if c.revoked_at is not None and c.vendor == inc.vendor
        }
        r.timeline = build_timeline(inc, revoked, hr.first_suspicious if hr else None)
        r.stats.update(credentials_in_scope=len(r.queue), feeds_in_scope=len(r.feeds))
        return _emit(r, args)
    raise AssertionError(args.cmd)


def _pseudo(args: argparse.Namespace) -> int:
    pairs: list[tuple[str, str]] = []
    try:
        with args.pairs.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if "original" not in row or "pseudonym" not in row:
                    raise InputError(f"{args.pairs}: needs 'original' and 'pseudonym' columns")
                pairs.append((row["original"] or "", row["pseudonym"] or ""))
    except OSError as exc:
        raise InputError(f"{args.pairs}: {exc.strerror}") from exc
    if not pairs:
        raise InputError(f"{args.pairs}: no rows")
    cons = find_construction(pairs, args.salt)
    if cons is None:
        print(
            f"no unkeyed construction reproduces {len(pairs)} pair(s): consistent with a keyed "
            "transform or a random token. Confirm the key or token table never left you."
        )
        return 0
    print(f"UNKEYED: {cons.describe()} reproduces all {len(pairs)} pair(s) [FD-PSEUDO-UNKEYED]")
    if args.domain:
        size = domain_size(args.domain)
        if size is None:
            print(f"domain {args.domain}: open; values are guessable from lists, not enumerated")
        else:
            secs = enumeration_seconds(size, args.hash_rate)
            print(
                f"domain {args.domain}: {size:.3g} values; time to enumerate at "
                f"{args.hash_rate:.0e} hashes/s: {human_seconds(secs)}"
            )
    if args.enumerate:
        with args.enumerate.open(newline="", encoding="utf-8") as fh:
            targets = [row.get("pseudonym", "") or "" for row in csv.DictReader(fh)]
        if not args.domain:
            raise InputError("--enumerate needs --domain")
        try:
            res = enumerate_reverse(targets, cons, args.domain, args.max_space)
        except ValueError as exc:
            raise InputError(str(exc)) from exc
        print(
            f"enumerated {res.tried:,} candidates: recovered {len(res.recovered)} of {res.total} "
            "pseudonyms (originals not printed)"
        )
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args)
    except InputError as exc:
        print(f"vblast: {exc}", file=sys.stderr)
        return 2
