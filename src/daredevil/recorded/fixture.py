"""Write an imported recording as an offline fixture directory (``hunt --offline`` reads it)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import yaml

from daredevil.models import Host, TelemetryEvent
from daredevil.recorded.source import RecordedSource


def write_fixture(
    events: Sequence[TelemetryEvent], out: Path, *, name: str, description: str
) -> Path:
    """Write ``manifest.yaml``, ``hosts.jsonl`` and ``events.jsonl``. Refuses a non-empty dir."""
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    source = RecordedSource(name, events)
    start, end = source.time_range()
    out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": name,
        "description": description,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "window_minutes": source.window_minutes,
        "simulated": False,
        "hunt_hours": max(1.0, (end - start).total_seconds() / 3600),
        "notes": "Imported by `daredevil import`. Events only: no per-window sense counts.",
    }
    (out / "manifest.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8", newline="\n"
    )
    hosts: list[Host] = source.hosts()
    (out / "hosts.jsonl").write_text(
        "".join(h.model_dump_json(exclude_none=True) + "\n" for h in hosts),
        encoding="utf-8",
        newline="\n",
    )
    ordered = sorted(events, key=lambda e: (e.time, e.host_id))
    (out / "events.jsonl").write_text(
        "".join(json.dumps(e.model_dump(mode="json"), sort_keys=False) + "\n" for e in ordered),
        encoding="utf-8",
        newline="\n",
    )
    return out
