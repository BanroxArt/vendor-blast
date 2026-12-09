"""Ended vendor relationships: data that should be gone and keys that should be dead.

The KARTE filing of 20 November 2026 says data from clients whose contracts had ended was still
held and included in what PLAID treats as leaked. The interagency third-party guidance lists
return or destruction of data, and the access a vendor still has, among the things to manage at
termination.
"""

from __future__ import annotations

from datetime import date, datetime

from .codes import CODES
from .model import Finding, Inventory


def assess_offboarding(inv: Inventory, today: date | None = None) -> list[Finding]:
    ref = today or (inv.as_of.date() if inv.as_of else None)
    findings: list[Finding] = []
    for v in sorted(inv.vendors.values(), key=lambda x: x.id):
        if not v.deletion_clause:
            findings.append(
                Finding(
                    "OB-CONTRACT",
                    CODES["OB-CONTRACT"].severity,
                    v.id,
                    "no return-or-destruction clause recorded",
                    {"status": v.status},
                )
            )
        if v.status != "ended":
            continue
        ev: dict[str, object] = {"ended": v.ended.isoformat() if v.ended else None}
        if v.deletion_confirmed is None:
            days = (ref - v.ended).days if ref and v.ended else None
            detail = "deletion not confirmed"
            if days is not None:
                detail += f", {days} days after the relationship ended"
            findings.append(
                Finding(
                    "OB-NODELETE", CODES["OB-NODELETE"].severity, v.id, detail, dict(ev, days_since_end=days)
                )
            )
        elif not v.deletion_evidence:
            findings.append(
                Finding(
                    "OB-NODELETE",
                    "medium",
                    v.id,
                    f"deletion marked confirmed on {v.deletion_confirmed} with no evidence recorded",
                    dict(ev, deletion_confirmed=v.deletion_confirmed.isoformat()),
                )
            )
        live = [c.id for c in inv.credentials if c.vendor == v.id and c.revoked_at is None]
        if live:
            findings.append(
                Finding(
                    "OB-LIVECRED",
                    CODES["OB-LIVECRED"].severity,
                    v.id,
                    "live credentials: " + ", ".join(sorted(live)),
                    dict(ev, credentials=sorted(live)),
                )
            )
        if v.ended is not None:
            late = [
                f.id
                for f in inv.feeds
                if f.vendor == v.id and f.last_sent is not None and _after(f.last_sent, v.ended)
            ]
            if late:
                findings.append(
                    Finding(
                        "OB-FEED-ACTIVE",
                        CODES["OB-FEED-ACTIVE"].severity,
                        v.id,
                        "feeds sent after the end date: " + ", ".join(sorted(late)),
                        dict(ev, feeds=sorted(late)),
                    )
                )
    return findings


def _after(ts: datetime, day: date) -> bool:
    return ts.date() > day
