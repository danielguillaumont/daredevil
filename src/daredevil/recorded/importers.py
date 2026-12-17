"""Turn public recordings into ``TelemetryEvent`` rows.

Two formats:

* **OTRF Security-Datasets** (``.json`` lines, or a ``.zip``/``.tar.gz`` of them): one flat
  object per event with ``Channel``, ``EventID``, ``Hostname``, ``TimeCreated`` (or
  ``@timestamp``) and the event's data fields at the top level.
* **EVTX** (Windows event log files), read with the optional ``python-evtx`` package
  (``uv sync --extra evtx``). Each record's XML ``System`` block gives channel, event ID,
  computer and time; ``EventData``/``UserData`` give the fields.

Both end in ``to_event``, which applies the same table mapping Sentinel uses: the Security
channel goes to ``SecurityEvent``, everything else to ``Event``.
"""

from __future__ import annotations

import json
import tarfile
import zipfile
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from defusedxml import ElementTree

from daredevil.models import TelemetryEvent

SECURITY = "Security"
# Columns that describe the record, not the event; everything else is an event field.
OTRF_META = frozenset(
    {
        "Channel", "EventID", "Hostname", "TimeCreated", "@timestamp", "@version", "SourceName",
        "ProviderGuid", "Level", "Keywords", "Task", "Opcode", "RecordNumber", "EventRecordID",
        "ExecutionProcessID", "ExecutionThreadID", "Message", "host", "port", "tags",
        "EventReceivedTime", "EventTime", "EventType_", "SourceModuleName", "SourceModuleType",
        "Severity", "SeverityValue", "ThreadID",
    }
)  # fmt: skip


def short_host(name: str) -> str:
    """Canonical host ID: upper-case NetBIOS part of a host or FQDN."""
    return name.split(".")[0].strip().upper() or "UNKNOWN"


def parse_time(value: str) -> datetime:
    text = value.strip().replace("Z", "+00:00")
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def to_event(
    *,
    channel: str,
    event_id: int,
    computer: str,
    time: datetime,
    provider: str | None,
    fields: dict[str, Any],
) -> TelemetryEvent:
    """One recorded event, mapped the way the AMA connector maps it into Sentinel tables."""
    table = "SecurityEvent" if channel == SECURITY else "Event"
    return TelemetryEvent(
        time=time.astimezone(UTC),
        host_id=short_host(computer),
        table=table,
        event_id=event_id,
        channel=channel,
        provider=provider,
        fields={**fields, "Computer": computer},
    )


# --- OTRF ---------------------------------------------------------------------------------


def otrf_record(row: dict[str, Any]) -> TelemetryEvent | None:
    """One OTRF JSON object, or None when it lacks a channel, event ID, host or time."""
    channel, event_id = row.get("Channel"), row.get("EventID")
    computer = row.get("Hostname") or row.get("Computer")
    when = row.get("TimeCreated") or row.get("@timestamp") or row.get("EventTime")
    if not channel or event_id is None or not computer or not when:
        return None
    try:
        eid = int(event_id)
        time = parse_time(str(when))
    except (TypeError, ValueError):
        return None
    fields = {k: v for k, v in row.items() if k not in OTRF_META}
    return to_event(
        channel=str(channel),
        event_id=eid,
        computer=str(computer),
        time=time,
        provider=row.get("SourceName"),
        fields=fields,
    )


def _decode(data: bytes) -> str:
    """Recordings mix encodings: UTF-16 with a BOM, UTF-8, and stray Windows-1252 bytes."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    return data.decode("utf-8-sig", errors="replace")


def _json_lines(data: bytes) -> Iterator[dict[str, Any]]:
    for line in _decode(data).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            yield row


def _otrf_rows(path: Path) -> Iterator[dict[str, Any]]:
    name = path.name.lower()
    if name.endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            for entry in sorted(archive.namelist()):
                if entry.lower().endswith(".json"):
                    yield from _json_lines(archive.read(entry))
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as archive:
            for member in sorted(archive.getmembers(), key=lambda m: m.name):
                if member.isfile() and member.name.lower().endswith(".json"):
                    raw = archive.extractfile(member)
                    if raw is not None:
                        yield from _json_lines(raw.read())
    else:
        yield from _json_lines(path.read_bytes())


def read_otrf(path: Path) -> list[TelemetryEvent]:
    """Every usable event in an OTRF dataset file, oldest first."""
    events = [e for row in _otrf_rows(path) if (e := otrf_record(row)) is not None]
    return sorted(events, key=lambda e: (e.time, e.host_id))


# --- EVTX ---------------------------------------------------------------------------------

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def evtx_record(xml: str) -> TelemetryEvent | None:
    """One EVTX record's XML, or None when it lacks a channel, event ID, computer or time."""
    root = ElementTree.fromstring(xml)
    system = root.find(f"{NS}System")
    if system is None:
        return None

    def text(tag: str) -> str:
        node = system.find(f"{NS}{tag}")
        return (node.text or "").strip() if node is not None and node.text else ""

    provider_node = system.find(f"{NS}Provider")
    provider = provider_node.get("Name") if provider_node is not None else None
    time_node = system.find(f"{NS}TimeCreated")
    when = time_node.get("SystemTime") if time_node is not None else None
    channel, computer, event_id = text("Channel"), text("Computer"), text("EventID")
    if not channel or not computer or not event_id or not when:
        return None
    fields: dict[str, Any] = {}
    data = root.find(f"{NS}EventData")
    if data is not None:
        for index, item in enumerate(data):
            key = item.get("Name") or f"param{index + 1}"
            fields[key] = (item.text or "").strip()
    user = root.find(f"{NS}UserData")
    if user is not None:
        for block in user:
            for item in block:
                fields[item.tag.split("}")[-1]] = (item.text or "").strip()
    try:
        return to_event(
            channel=channel,
            event_id=int(event_id),
            computer=computer,
            time=parse_time(when),
            provider=provider,
            fields=fields,
        )
    except ValueError:
        return None


def _evtx_xml(path: Path) -> Iterable[str]:
    try:
        from Evtx.Evtx import Evtx  # type: ignore[import-untyped]  # optional extra
    except ImportError as exc:  # pragma: no cover - depends on the extra
        raise RuntimeError("reading EVTX needs the evtx extra: uv sync --extra evtx") from exc
    with Evtx(str(path)) as log:
        for record in log.records():
            try:
                yield str(record.xml())
            except Exception:  # noqa: S112 - a corrupt record must not end the import
                continue


def read_evtx(path: Path) -> list[TelemetryEvent]:
    """Every usable record in an EVTX file, oldest first."""
    events = [e for xml in _evtx_xml(path) if (e := evtx_record(xml)) is not None]
    return sorted(events, key=lambda e: (e.time, e.host_id))


def read_recording(path: Path, fmt: str) -> list[TelemetryEvent]:
    if fmt == "otrf":
        return read_otrf(path)
    if fmt == "evtx":
        return read_evtx(path)
    raise ValueError(f"unknown recording format {fmt!r} (otrf or evtx)")
