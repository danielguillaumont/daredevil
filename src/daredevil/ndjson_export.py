"""Write a fixture as an ECS NDJSON export (v10): ``daredevil export ndjson``.

Shows what the generic NDJSON source expects, and lets every scenario be replayed through the
same path a real Elastic or Splunk export takes. Windows event log and Sysmon rows become ECS
``winlog`` events; every sense and channel count becomes a wide summary row, minus what the
exported events already count, so that reading the export back gives the fixture's numbers.
Defender-only tables (``Device*``), DNS server, firewall and sign-in rows are not exported as
events: their senses travel as counts.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

import yaml

from daredevil.sources.base import TelemetrySource
from daredevil.sources.ndjson import load_mapping, map_row

WINLOG_TABLES = ("Event", "SecurityEvent")


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def host_names(source: TelemetrySource) -> dict[str, str]:
    """Host ID -> the name an ECS export carries (FQDN in lower case when known)."""
    return {h.host_id: (h.fqdn or h.host_id).lower() for h in source.hosts()}


def ecs_rows(source: TelemetrySource) -> list[dict[str, Any]]:
    start, end = source.time_range()
    names = host_names(source)
    rows = []
    for e in source.events(start, end, tables=WINLOG_TABLES):
        winlog: dict[str, Any] = {"channel": e.channel, "event_data": e.fields}
        if e.event_id is not None:
            winlog["event_id"] = e.event_id
        if e.provider:
            winlog["provider_name"] = e.provider
        rows.append(
            {
                "@timestamp": _iso(e.time),
                "host": {"name": names.get(e.host_id, e.host_id.lower())},
                "event": {"module": "sysmon" if "Sysmon" in (e.channel or "") else "windows"},
                "winlog": winlog,
            }
        )
    return rows


def export(
    source: TelemetrySource,
    *,
    name: str,
    description: str = "",
    extra_rows: Iterable[dict[str, Any]] = (),
) -> dict[str, str]:
    """File name -> text of an ECS NDJSON export of ``source``."""
    mapping = load_mapping("ecs")
    step = timedelta(minutes=source.window_minutes)
    start, end = source.time_range()
    names = host_names(source)
    events = [*ecs_rows(source), *extra_rows]
    already: Counter[tuple[str, datetime, str]] = Counter()
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    for row in events:
        mapped = map_row(mapping, row)
        if mapped is None:
            raise ValueError(f"exported row the ECS mapping can't read: {row}")
        sense, ev = mapped
        window = ev.time - ((ev.time - epoch) % step)
        already[(ev.host_id, window, sense)] += 1
        if ev.channel and ev.table in WINLOG_TABLES:
            already[(ev.host_id, window, f"ch:{ev.channel}")] += 1
    wide: dict[tuple[str, datetime], dict[str, dict[str, int]]] = {}
    for reading in source.readings(start, end):
        n = reading.event_count - already[(reading.host_id, reading.window_start, reading.sense)]
        if n > 0:
            bucket = wide.setdefault((reading.host_id, reading.window_start), {})
            bucket.setdefault("senses", {})[reading.sense] = n
    for reading in source.readings(start, end, by_channel=True):
        key = (reading.host_id, reading.window_start, f"ch:{reading.channel}")
        n = reading.event_count - already[key]
        if n > 0 and reading.channel:
            bucket = wide.setdefault((reading.host_id, reading.window_start), {})
            bucket.setdefault("channels", {})[reading.channel] = n
    counts = [
        {"window_start": _iso(w), "host": names.get(h, h.lower()), **bucket}
        for (h, w), bucket in sorted(wide.items(), key=lambda kv: (kv[0][1], kv[0][0]))
    ]
    events.sort(key=lambda r: (str(r.get("@timestamp")), json.dumps(r, sort_keys=True)))

    def lines(rows: Iterable[dict[str, Any]]) -> str:
        return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)

    info = {
        "name": name,
        "description": description,
        "mapping": "ecs",
        "simulated": source.simulated,
        "window_minutes": source.window_minutes,
    }
    hosts = [h.model_dump(mode="json", exclude_defaults=True) for h in source.hosts()]
    return {
        "export.yaml": yaml.safe_dump(info, sort_keys=False, width=100),
        "hosts.ndjson": lines(hosts),
        "counts.ndjson": lines(counts),
        "events.ndjson": lines(events),
    }
