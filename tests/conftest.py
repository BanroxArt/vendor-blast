from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from vendorblast import synth
from vendorblast.model import (
    Incident,
    Inventory,
    LogEvent,
    incident_from_dict,
    inventory_from_dict,
    iter_events,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def inv() -> Inventory:
    return inventory_from_dict(tomllib.loads(synth.INVENTORY))


@pytest.fixture(scope="session")
def inc() -> Incident:
    return incident_from_dict(tomllib.loads(synth.INCIDENT))


@pytest.fixture(scope="session")
def events() -> list[LogEvent]:
    return list(iter_events(synth.logs()))


def inv_from(text: str) -> Inventory:
    return inventory_from_dict(tomllib.loads(text))


BASE_VENDOR = """
[org]
name = "t"
as_of = "2026-11-20T00:00:00+00:00"
[[vendor]]
id = "v"
egress = ["192.0.2.0/28"]
deletion_clause = true
"""
