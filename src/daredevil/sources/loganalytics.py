"""Live telemetry from a Log Analytics workspace (Microsoft Sentinel).

All Azure access goes through a ``QueryRunner``: ``AzureLogsRunner`` wraps
``azure.monitor.query.LogsQueryClient`` with ``DefaultAzureCredential``; tests pass a fake.
Counts are zero-filled in Python so live readings behave exactly like fixture readings.
Queries are read-only.
"""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import structlog
from defusedxml import ElementTree

from daredevil.models import SENSES, Host, Sense, SenseReading, TelemetryEvent
from daredevil.sources import kql
from daredevil.sources.fixture import channel_sense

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


def short_host(name: str) -> str:
    return name.split(".")[0].upper() if name else ""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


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

    @property
    def runner(self) -> QueryRunner:
        if self._runner is None:
            self._runner = AzureLogsRunner(self.workspace_id, timeout_s=self._timeout_s)
        return self._runner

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
            if ip and _is_ip(ip):
                entry["ips"].add(ip)
            entry["tags"].update(_parse_tags(row.get("Tags")))
        self._hosts = [
            Host.model_validate(
                {**e, "ips": tuple(sorted(e["ips"])), "tags": tuple(sorted(e["tags"]))}
            )
            for e in sorted(merged.values(), key=lambda e: e["host_id"])
        ]
        return self._hosts

    def _resolver(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for host in self.hosts():
            mapping[host.host_id] = host.host_id
            for ip in host.ips:
                mapping[ip] = host.host_id
        return mapping

    def _resolve(self, key: str, mapping: dict[str, str]) -> str | None:
        if not key:
            return None
        if _is_ip(key):
            return mapping.get(key)  # unknown IPs are not attributed to any host
        return short_host(key)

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
        mapping = self._resolver()
        host_ids = [host_id] if host_id else [h.host_id for h in self.hosts()]
        start, end = self._floor(start), end
        counts: dict[tuple[str, str, str, datetime], int] = defaultdict(int)
        channels: dict[str, set[str]] = defaultdict(set)
        for sense in wanted:
            query = kql.sense_counts(sense, start, end, self._window_minutes)
            for row in self.runner.run(query, start, end):
                hid = self._resolve(str(row.get("HostKey") or ""), mapping)
                if hid is None or hid not in host_ids:
                    continue
                channel = str(row.get("Channel") or "")
                window = self._floor(_as_datetime(row["Window"]))
                counts[(hid, sense, channel if by_channel else "", window)] += int(row["Count"])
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
                        )
                        for sense in wanted
                    )
                window += step
        return out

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
        mapping = self._resolver()
        ids = list(event_ids) if event_ids is not None else None
        out: list[TelemetryEvent] = []
        for table in tables if tables is not None else kql.NOTABLE_TABLES:
            if table not in kql.HOST_COLUMN:
                continue  # tables this source can't serve (e.g. fixture-only) return nothing
            for row in self.runner.run(kql.events_query(table, start, end, ids), start, end):
                hid = self._resolve(str(row.get("HostKey") or ""), mapping)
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
