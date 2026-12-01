"""Tripwire: did someone touch the controls used to blind sensors? (BUILD_PLAN §6.3)

Event-match helpers shared by the Tripwire detections. Matching itself lives in each
detection's ``reference.py`` so it reads like the KQL; this module groups hits into bursts
(one tampering session = one finding) and formats evidence.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import timedelta
from typing import Any

from daredevil.models import TelemetryEvent


def field(event: TelemetryEvent, *names: str, default: str = "") -> str:
    """First present field among ``names``, as a string."""
    for name in names:
        value = event.fields.get(name)
        if value is not None and value != "":
            return str(value)
    return default


def bursts(events: Iterable[TelemetryEvent], gap: timedelta) -> list[list[TelemetryEvent]]:
    """Cluster events per host: a new burst starts after ``gap`` of quiet."""
    per_host: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for event in events:
        per_host[event.host_id].append(event)
    out: list[list[TelemetryEvent]] = []
    for host_events in per_host.values():
        host_events.sort(key=lambda e: e.time)
        current: list[TelemetryEvent] = []
        for event in host_events:
            if current and event.time - current[-1].time > gap:
                out.append(current)
                current = []
            current.append(event)
        if current:
            out.append(current)
    return sorted(out, key=lambda b: (b[0].time, b[0].host_id))


def event_evidence(event: TelemetryEvent) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "type": "event",
        "time": event.time.isoformat(),
        "table": event.table,
    }
    if event.event_id is not None:
        evidence["event_id"] = event.event_id
    if event.channel:
        evidence["channel"] = event.channel
    if event.replay:
        evidence["replay"] = True
    evidence["fields"] = dict(event.fields)
    return evidence


def describe_ids(events: Sequence[TelemetryEvent]) -> str:
    """``"Event 5001, 5007"`` style summary of the event IDs in a burst."""
    ids = sorted({e.event_id for e in events if e.event_id is not None})
    tables = sorted({e.table for e in events if e.event_id is None})
    parts = [f"event {', '.join(str(i) for i in ids)}"] if ids else []
    parts += tables
    return "; ".join(parts)
