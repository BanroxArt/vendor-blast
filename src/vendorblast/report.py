"""Text, JSON and Markdown output, and the evidence pack."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .blast import QueueItem
from .codes import CODES, SEVERITIES, SOURCE_URLS, SOURCES
from .fields import FeedScore
from .model import Finding, Incident

DISCLAIMER = "Engineering checklist, not legal advice."


def sort_findings(fs: Sequence[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (-SEVERITIES.index(f.severity), f.code, f.subject))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    queue: list[QueueItem] = field(default_factory=list)
    feeds: list[FeedScore] = field(default_factory=list)
    incident: Incident | None = None
    inputs: dict[str, str] = field(default_factory=dict)  # name -> sha256
    stats: dict[str, Any] = field(default_factory=dict)
    timeline: list[tuple[datetime, str]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c.get(s, 0) for s in reversed(SEVERITIES)}


def build_timeline(
    inc: Incident, revoked: dict[str, datetime], first_suspicious: datetime | None
) -> list[tuple[datetime, str]]:
    rows: list[tuple[datetime, str]] = [(inc.compromise_start, "compromise start (vendor)")]
    for label, t in (
        ("vendor detected", inc.detected),
        ("vendor services stopped", inc.vendor_dark),
        ("vendor contained", inc.contained),
        ("notice received", inc.notice_received),
    ):
        if t is not None:
            rows.append((t, label))
    for cred, t in revoked.items():
        rows.append((t, f"revoked at issuer: {cred}"))
    if first_suspicious is not None:
        rows.append((first_suspicious, "first suspicious downstream call"))
    tz = inc.compromise_start.tzinfo
    rows = [(t.astimezone(tz), e) for t, e in rows]
    rows.sort(key=lambda r: r[0])
    return rows


def to_json(r: Report) -> str:
    out: dict[str, Any] = {
        "tool": "vendor-blast",
        "version": __version__,
        "counts": r.counts(),
        "findings": [f.as_dict() for f in sort_findings(r.findings)],
        "queue": [
            {
                "rank": q.rank,
                "credential": q.credential,
                "vendor": q.vendor,
                "service": q.service,
                "capability": q.capability,
                "environment": q.environment,
                "status": q.status,
                "revoke_by": q.revoke_by.isoformat() if q.revoke_by else None,
                "how": q.how,
                "score": q.score,
            }
            for q in r.queue
        ],
        "feeds": [
            {
                "feed": s.feed,
                "vendor": s.vendor,
                "dataset": s.dataset,
                "tier": s.tier,
                "records": s.records,
                "classes": list(s.classes),
            }
            for s in r.feeds
        ],
        "timeline": [{"at": t.isoformat(), "event": e} for t, e in r.timeline],
        "inputs": r.inputs,
        "stats": r.stats,
        "note": DISCLAIMER,
    }
    return json.dumps(out, indent=2, ensure_ascii=False, default=str)


def to_text(r: Report) -> str:
    lines: list[str] = []
    c = r.counts()
    lines.append("vendor-blast " + __version__ + ": " + ", ".join(f"{k} {v}" for k, v in c.items()))
    if r.queue:
        lines.append("")
        lines.append("Revocation queue")
        for q in r.queue:
            by = q.revoke_by.isoformat() if q.revoke_by else "-"
            lines.append(
                f"  {q.rank:>3}. {q.credential:<28} {q.service:<20} {q.capability:<5} "
                f"{q.environment:<5} {q.status:<12} by {by}  via {q.how}"
            )
    if r.feeds:
        lines.append("")
        lines.append("Feeds")
        for s in r.feeds:
            lines.append(f"  {s.feed:<24} {s.tier:<6} {s.records:>12,} records  {', '.join(s.classes)}")
    if r.findings:
        lines.append("")
        lines.append("Findings")
        for f in sort_findings(r.findings):
            lines.append(f"  [{f.severity:<6}] {f.code:<20} {f.subject}")
            lines.append(f"           {f.detail}")
    if r.timeline:
        lines.append("")
        lines.append("Timeline")
        for t, e in r.timeline:
            lines.append(f"  {t.isoformat()}  {e}")
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines) + "\n"


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(r: Report) -> str:
    out: list[str] = ["# Vendor breach response pack", ""]
    if r.incident is not None:
        inc = r.incident
        out.append(f"Vendor: `{inc.vendor}`" + (f" ({inc.title})" if inc.title else ""))
        out.append(f"Compromise start: {inc.compromise_start.isoformat()}")
        if inc.categories:
            out.append("Categories in scope: " + ", ".join(sorted(inc.categories)))
        out.append("")
    c = r.counts()
    out.append("Findings: " + ", ".join(f"{k} {v}" for k, v in c.items()))
    out.append("")
    if r.timeline:
        out += ["## Timeline", "", "| at | event |", "|---|---|"]
        out += [f"| {t.isoformat()} | {_md_escape(e)} |" for t, e in r.timeline]
        out.append("")
    if r.queue:
        out += [
            "## Revocation queue",
            "",
            "| # | credential | service | capability | env | status | revoke by | how |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for q in r.queue:
            by = q.revoke_by.isoformat() if q.revoke_by else ""
            out.append(
                f"| {q.rank} | `{q.credential}` | {_md_escape(q.service)} | {q.capability} | "
                f"{q.environment} | {q.status} | {by} | {_md_escape(q.how)} |"
            )
        out.append("")
    if r.feeds:
        out += ["## Feeds", "", "| feed | dataset | tier | records | classes |", "|---|---|---|---|---|"]
        for s in r.feeds:
            out.append(
                f"| `{s.feed}` | {_md_escape(s.dataset)} | {s.tier} | {s.records:,} | "
                f"{', '.join(s.classes)} |"
            )
        out.append("")
    if r.findings:
        out += ["## Findings", "", "| severity | code | subject | detail |", "|---|---|---|---|"]
        for f in sort_findings(r.findings):
            out.append(f"| {f.severity} | `{f.code}` | {_md_escape(f.subject)} | {_md_escape(f.detail)} |")
        out.append("")
        used = sorted({CODES[f.code].source for f in r.findings} - {"own"})
        if used:
            out += ["## Sources for the codes above", ""]
            out += [f"- {SOURCES[s]}: {SOURCE_URLS[s]}" for s in used]
            out.append("")
    if r.inputs:
        out += ["## Inputs", "", "| file | sha256 |", "|---|---|"]
        out += [f"| {_md_escape(n)} | `{h}` |" for n, h in sorted(r.inputs.items())]
        out.append("")
    if r.stats:
        out += ["## Counts", ""]
        out += [f"- {k}: {v}" for k, v in sorted(r.stats.items())]
        out.append("")
    out.append(f"Generated by vendor-blast {__version__}. {DISCLAIMER}")
    return "\n".join(out) + "\n"


def render(r: Report, fmt: str) -> str:
    if fmt == "json":
        return to_json(r)
    if fmt == "md":
        return to_markdown(r)
    return to_text(r)
