"""Live telemetry from a Log Analytics workspace (Microsoft Sentinel).

All Azure access goes through a ``QueryRunner``: ``AzureLogsRunner`` wraps
``azure.monitor.query.LogsQueryClient`` with ``DefaultAzureCredential``; tests pass a fake.
Counts are zero-filled in Python so live readings behave exactly like fixture readings.
Queries are read-only.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import structlog
from defusedxml import ElementTree

from daredevil.config import HostMapConfig
from daredevil.models import SENSES, Host, Sense, SenseReading, TelemetryEvent
from daredevil.sources import kql, mdeapi
from daredevil.sources.fixture import channel_sense
from daredevil.sources.hostmap import HostMap, IdentityFact, is_ip, short_host

__all__ = ["LogAnalyticsSource", "parse_event_data", "short_host"]

log = structlog.get_logger(__name__)

Row = dict[str, Any]


class LiveQueryError(RuntimeError):
    """A Log Analytics query failed."""


class QueryRunner(Protocol):
    def run(self, query: str, start: datetime, end: datetime) -> list[Row]: ...


class AzureLogsRunner:
    """``QueryRunner`` over ``LogsQueryClient`` (imported lazily so offline mode never needs it)."""

    def __init__(self, workspace_id: str, timeout_s: int = 120, credential: Any = None) -> None:
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient

        self.workspace_id = workspace_id
        self.timeout_s = timeout_s
        self._client = LogsQueryClient(credential or DefaultAzureCredential())

    def run(self, query: str, start: datetime, end: datetime) -> list[Row]:
        from azure.monitor.query import LogsQueryStatus

        result = self._client.query_workspace(
            self.workspace_id, query, timespan=(start, end), server_timeout=self.timeout_s
        )
        if result.status == LogsQueryStatus.SUCCESS:
            tables = result.tables
        elif result.status == LogsQueryStatus.PARTIAL:
            log.warning("partial_query_result", error=str(result.partial_error))
            tables = result.partial_data
        else:
            raise LiveQueryError(f"query failed: {result}")
        rows: list[Row] = []
        for table in tables:
            columns = list(table.columns)
            rows.extend(dict(zip(columns, row, strict=False)) for row in table.rows)
        return rows


def _as_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def parse_event_data(xml_text: str) -> dict[str, str]:
    """Flatten Windows ``EventData`` / ``UserData`` XML into ``{name: value}``.

    ``<Data Name="New Value">x</Data>`` becomes ``{"New Value": "x"}``; ``UserData`` leaves
    (``<Channel>System</Channel>``) become ``{"Channel": "System"}``.
    """
    if not xml_text or not xml_text.lstrip().startswith("<"):
        return {}
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        return {}
    out: dict[str, str] = {}
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        name = element.attrib.get("Name")
        text = (element.text or "").strip()
        if tag == "Data" and name:
            out[name] = text
        elif len(element) == 0 and text and tag not in ("Data", "DataItem"):
            out.setdefault(tag, text)
    return out


class LogAnalyticsSource:
    """``TelemetrySource`` backed by a Log Analytics workspace."""

    def __init__(
        self,
        workspace_id: str,
        window_minutes: int = 15,
        *,
        timespan_hours: float = 192.0,
        runner: QueryRunner | None = None,
        timeout_s: int = 120,
        now: datetime | None = None,
        hostmap: HostMapConfig | None = None,
    ) -> None:
        if not workspace_id:
            raise ValueError("workspace_id is required for live mode")
        self.workspace_id = workspace_id
        self._window_minutes = window_minutes
        self._timespan = timedelta(hours=timespan_hours)
        self._timeout_s = timeout_s
        self._runner = runner
        self._now = now
        self._hosts: list[Host] | None = None
        self._hostmap_cfg = hostmap
        self._host_map: HostMap | None = None
        self._audit_log: Path | None = None
        self._machine_actions: mdeapi.MachineActions | None = None

    @property
    def runner(self) -> QueryRunner:
        if self._runner is None:
            self._runner = AzureLogsRunner(self.workspace_id, timeout_s=self._timeout_s)
        if self._audit_log is not None:
            from daredevil.audit import AuditedRunner

            self._runner = AuditedRunner(self._runner, self._audit_log)
            self._audit_log = None
        return self._runner

    def use_machine_actions(self, client: mdeapi.MachineActions) -> None:
        """Serve ``MdeMachineActions`` from the read-only MDE API (DD-028)."""
        self._machine_actions = client

    def audit_queries(self, log_path: Path) -> None:
        """Log every query this source sends to ``log_path`` (hash-chained)."""
        self._audit_log = log_path

    @property
    def name(self) -> str:
        return "loganalytics"

    @property
    def simulated(self) -> bool:
        return False

    @property
    def window_minutes(self) -> int:
        return self._window_minutes

    def _floor(self, t: datetime) -> datetime:
        step = self._window_minutes * 60
        epoch = int(t.timestamp())
        return datetime.fromtimestamp(epoch - epoch % step, tz=UTC)

    def time_range(self) -> tuple[datetime, datetime]:
        end = self._floor(self._now or datetime.now(UTC))
        return end - self._timespan, end

    # ------------------------------------------------------------------ hosts

    def hosts(self) -> list[Host]:
        if self._hosts is not None:
            return self._hosts
        start, end = self.time_range()
        merged: dict[str, dict[str, Any]] = {}
        for row in self.runner.run(kql.hosts_query(start, end), start, end):
            host_id = short_host(str(row.get("Name") or ""))
            if not host_id:
                continue
            entry = merged.setdefault(
                host_id, {"host_id": host_id, "ips": set(), "tags": set(), "kind": "workstation"}
            )
            name = str(row.get("Name") or "")
            if "." in name:
                entry["fqdn"] = name.lower()
            for key, column in (("device_id", "DeviceId"), ("aad_device_id", "AadDeviceId")):
                if row.get(column):
                    entry[key] = str(row[column])
            if str(row.get("DeviceType") or "").lower() == "server":
                entry["kind"] = "server"
            ip = str(row.get("Ip") or "")
            if ip and is_ip(ip):
                entry["ips"].add(ip)
            entry["tags"].update(_parse_tags(row.get("Tags")))
        self._hosts = [
            Host.model_validate(
                {**e, "ips": tuple(sorted(e["ips"])), "tags": tuple(sorted(e["tags"]))}
            )
            for e in sorted(merged.values(), key=lambda e: e["host_id"])
        ]
        return self._hosts

    def host_map(self) -> HostMap:
        """Inventory plus time-stamped IP claims (BUILD_PLAN §3.2)."""
        if self._host_map is not None:
            return self._host_map
        start, end = self.time_range()
        known = {h.host_id for h in self.hosts()}
        facts = []
        for row in self.runner.run(
            kql.ip_claims_query(start, end, self._window_minutes), start, end
        ):
            host_id, ip = short_host(str(row.get("Name") or "")), str(row.get("Ip") or "")
            if host_id in known and is_ip(ip):
                facts.append(
                    IdentityFact(
                        time=_as_datetime(row["Time"]),
                        host_id=host_id,
                        kind="ip",
                        value=ip,
                        source=str(row.get("Source") or "live"),
                    )
                )
        self._host_map = HostMap(self.hosts(), facts, self._hostmap_cfg)
        return self._host_map

    # ------------------------------------------------------------------ readings

    def readings(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        senses: Iterable[Sense] | None = None,
        by_channel: bool = False,
    ) -> list[SenseReading]:
        wanted = [s for s in SENSES if senses is None or s in set(senses)]
        if by_channel:
            wanted = [s for s in wanted if s in ("eventlog", "sysmon")]
        host_map = self.host_map()
        host_ids = [host_id] if host_id else [h.host_id for h in self.hosts()]
        start, end = self._floor(start), end
        counts: dict[tuple[str, str, str, datetime], int] = defaultdict(int)
        confidence: dict[tuple[str, str, str, datetime], float] = {}
        channels: dict[str, set[str]] = defaultdict(set)
        for sense in wanted:
            query = kql.sense_counts(sense, start, end, self._window_minutes)
            for row in self.runner.run(query, start, end):
                window = self._floor(_as_datetime(row["Window"]))
                # Device ID first (survives renames and duplicate names), name as fallback.
                device = str(row.get("DeviceKey") or "")
                key_used = device if host_map.knows(device) else str(row.get("HostKey") or "")
                res = host_map.attribute(key_used, window)
                hid = res.host_id
                if hid is None or hid not in host_ids:
                    continue
                channel = str(row.get("Channel") or "")
                key = (hid, sense, channel if by_channel else "", window)
                counts[key] += int(row["Count"])
                confidence[key] = min(confidence.get(key, 1.0), res.confidence)
                if by_channel and channel:
                    channels[hid].add(channel)
        out: list[SenseReading] = []
        step = timedelta(minutes=self._window_minutes)
        for hid in host_ids:
            window = start
            while window < end:
                if by_channel:
                    for channel in sorted(channels.get(hid, set())):
                        sense = channel_sense(channel)
                        if sense in wanted:
                            out.append(
                                SenseReading(
                                    host_id=hid,
                                    sense=sense,
                                    window_start=window,
                                    event_count=counts.get((hid, sense, channel, window), 0),
                                    channel=channel,
                                )
                            )
                else:
                    out.extend(
                        SenseReading(
                            host_id=hid,
                            sense=sense,
                            window_start=window,
                            event_count=counts.get((hid, sense, "", window), 0),
                            mapping_confidence=confidence.get((hid, sense, "", window), 1.0),
                        )
                        for sense in wanted
                    )
                window += step
        return out

    # ------------------------------------------------------------------ lag

    def ingestion_lag(self, hours: int = 24) -> list[Row]:
        """Per-table ingestion delay (``ingestion_time() - TimeGenerated``) over ``hours``."""
        end = self._floor(self._now or datetime.now(UTC))
        start = end - timedelta(hours=hours)
        return self.runner.run(kql.ingestion_lag_query(hours), start, end)

    def table_freshness(
        self, tables: Iterable[str], start: datetime, end: datetime
    ) -> dict[str, datetime | None]:
        """When each table last had a row in ``[start, end)`` (None: no rows, or no table)."""
        wanted = list(tables)
        last: dict[str, datetime | None] = dict.fromkeys(wanted)
        for row in self.runner.run(kql.table_freshness_query(wanted), start, end):
            table = str(row.get("Table") or "")
            if table in last and row.get("LastSeen"):
                last[table] = _as_datetime(row["LastSeen"])
        return last

    # ------------------------------------------------------------------ events

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        host_map = self.host_map()
        ids = list(event_ids) if event_ids is not None else None
        out: list[TelemetryEvent] = []
        for table in tables if tables is not None else kql.NOTABLE_TABLES:
            if table == mdeapi.TABLE and self._machine_actions is not None:
                for event in self._machine_actions.events(start, end):
                    res = host_map.attribute(str(event.fields.get("machineId") or ""), event.time)
                    if not res.resolved:
                        res = host_map.attribute(
                            str(event.fields.get("computerDnsName")), event.time
                        )
                    if res.host_id is not None and host_id in (None, res.host_id):
                        out.append(event.model_copy(update={"host_id": res.host_id}))
                continue
            if table not in kql.HOST_COLUMN:
                continue  # tables this source can't serve (e.g. fixture-only) return nothing
            control_plane = table in kql.CONTROL_PLANE_TABLES
            if control_plane and host_id not in (None, kql.CONTROL_PLANE_HOST):
                continue
            for row in self.runner.run(kql.events_query(table, start, end, ids), start, end):
                at = _as_datetime(row["Time"]) if row.get("Time") else None
                hid = (
                    kql.CONTROL_PLANE_HOST
                    if control_plane
                    else host_map.attribute(str(row.get("HostKey") or ""), at).host_id
                )
                if hid is None or (host_id is not None and hid != host_id):
                    continue
                out.append(_row_to_event(table, hid, row))
        return sorted(out, key=lambda e: e.time)


_DROP_FIELDS = {"TimeGenerated", "TenantId", "_ResourceId", "Type", "SourceSystem", "MG"}


def _parse_tags(value: Any) -> set[str]:
    if not value:
        return set()
    text = str(value)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {t.strip() for t in text.split(",") if t.strip()}
    if isinstance(parsed, list):
        return {str(t) for t in parsed}
    return {str(parsed)}


def _row_to_event(table: str, host_id: str, row: Row) -> TelemetryEvent:
    raw = row.get("Fields") or {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = {}
    fields: dict[str, Any] = {k: v for k, v in dict(raw).items() if k not in _DROP_FIELDS}
    fields.update(parse_event_data(str(row.get("EventData") or "")))
    fields.pop("EventData", None)
    event_id = row.get("EventID")
    return TelemetryEvent(
        time=_as_datetime(row["Time"]),
        host_id=host_id,
        table=table,
        event_id=int(event_id) if event_id not in (None, "") else None,
        channel=str(row.get("Channel") or "") or None,
        provider=str(row.get("Provider") or "") or None,
        fields=fields,
    )
