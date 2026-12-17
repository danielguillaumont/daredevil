"""KQL templates used by the live Log Analytics source.

Queries are built only from fixed templates. Values that come from callers are either
datetimes, integers, or names validated against an allow-list, so no caller-controlled text is
spliced into a query unescaped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime

from daredevil.models import Sense

SHORT_HOST = 'let ShortHost = (name: string) { toupper(tostring(split(name, ".")[0])) };'
SYSMON_SOURCE = "Microsoft-Windows-Sysmon"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

EDR_TABLES = (
    "DeviceEvents",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceRegistryEvents",
    "DeviceFileEvents",
)

# Table -> expression that yields the host key for that table.
HOST_COLUMN: dict[str, str] = {
    "SecurityEvent": "Computer",
    "Event": "Computer",
    "DeviceInfo": "DeviceName",
    "DeviceEvents": "DeviceName",
    "DeviceProcessEvents": "DeviceName",
    "DeviceNetworkEvents": "DeviceName",
    "DeviceRegistryEvents": "DeviceName",
    "DeviceFileEvents": "DeviceName",
    "DeviceImageLoadEvents": "DeviceName",
    "DnsEvents": "ClientIP",
    "CommonSecurityLog": "SourceIP",
    "SigninLogs": "tostring(DeviceDetail.displayName)",
    "IdentityLogonEvents": "DeviceName",
    # Azure control plane (DD-015): no endpoint; every row belongs to the pseudo-host AZURE.
    "SentinelAudit": "'AZURE'",
    "AzureActivity": "'AZURE'",
}
CONTROL_PLANE_TABLES = frozenset({"SentinelAudit", "AzureActivity"})
CONTROL_PLANE_HOST = "AZURE"
EVENT_ID_TABLES = {"SecurityEvent", "Event"}
NOTABLE_TABLES = (
    "SecurityEvent",
    "Event",
    "DeviceInfo",
    "DeviceEvents",
    "DeviceRegistryEvents",
    "DeviceFileEvents",
    "DnsEvents",
)

_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")


def kql_datetime(value: datetime) -> str:
    return f"datetime({value.isoformat()})"


def kql_string(value: str) -> str:
    """Verbatim KQL string literal (``@"..."`` with doubled quotes)."""
    return '@"' + value.replace('"', '""') + '"'


def time_filter(start: datetime, end: datetime) -> str:
    return f"| where TimeGenerated >= {kql_datetime(start)} and TimeGenerated < {kql_datetime(end)}"


def _bin(window_minutes: int) -> str:
    return f"bin(TimeGenerated, {int(window_minutes)}m)"


def sense_counts(sense: Sense, start: datetime, end: datetime, window_minutes: int) -> str:
    """Query returning ``HostKey, DeviceKey, Channel, Window, Count`` rows for one sense.

    ``DeviceKey`` is the device ID where the table has one (MDE ``DeviceId``, Entra
    ``DeviceDetail.deviceId``): it survives renames and duplicate names, so it is tried first
    and the name is the fallback (v6).
    """
    tf = time_filter(start, end)
    b = _bin(window_minutes)
    by = f"by HostKey, DeviceKey, Channel, Window = {b}"
    if sense == "edr":
        body = (
            f"union {', '.join(EDR_TABLES)} {tf} "
            "| extend HostKey = DeviceName, DeviceKey = DeviceId, Channel = '' "
            f"| summarize Count = count() {by}"
        )
    elif sense == "eventlog":
        body = (
            f"union (SecurityEvent {tf} | extend HostKey = Computer, Channel = 'Security'), "
            f"(Event {tf} | where Source != '{SYSMON_SOURCE}' "
            f"| extend HostKey = Computer, Channel = EventLog) "
            "| extend DeviceKey = '' "
            f"| summarize Count = count() {by}"
        )
    elif sense == "sysmon":
        # VERIFY-IN-LAB: Source value for Sysmon rows collected by an AMA DCR.
        body = (
            f"Event {tf} | where Source == '{SYSMON_SOURCE}' "
            f"| extend HostKey = Computer, DeviceKey = '', Channel = '{SYSMON_CHANNEL}' "
            f"| summarize Count = count() {by}"
        )
    elif sense == "network":
        # ASIM keeps this vendor-neutral. VERIFY-IN-LAB: parser deployed in the workspace.
        body = (
            f"_Im_NetworkSession(starttime={kql_datetime(start)}, endtime={kql_datetime(end)}) "
            f"| extend HostKey = coalesce(SrcHostname, SrcIpAddr), DeviceKey = '', Channel = '' "
            f"| summarize Count = count() {by}"
        )
    elif sense == "dns":
        body = (
            f"_Im_Dns(starttime={kql_datetime(start)}, endtime={kql_datetime(end)}) "
            f"| extend HostKey = coalesce(SrcHostname, SrcIpAddr), DeviceKey = '', Channel = '' "
            f"| summarize Count = count() {by}"
        )
    else:  # identity
        body = (
            f"union isfuzzy=true "
            f"(SigninLogs {tf} | extend HostKey = tostring(DeviceDetail.displayName), "
            "DeviceKey = tostring(DeviceDetail.deviceId)), "
            f"(IdentityLogonEvents {tf} | extend HostKey = DeviceName, DeviceKey = '') "
            f"| where isnotempty(HostKey) | extend Channel = '' "
            f"| summarize Count = count() {by}"
        )
    return body + " | project HostKey, DeviceKey, Channel, Window, Count"


def events_query(
    table: str, start: datetime, end: datetime, event_ids: Iterable[int] | None = None
) -> str:
    """Query returning ``Time, HostKey, EventID, Channel, Provider, EventData, Fields`` rows."""
    if table not in HOST_COLUMN or not _SAFE_NAME.match(table):
        raise ValueError(f"unsupported table for live events: {table!r}")
    parts = [f"{table} {time_filter(start, end)}"]
    ids = sorted({int(i) for i in event_ids}) if event_ids is not None else None
    if ids is not None and table in EVENT_ID_TABLES:
        parts.append(f"| where EventID in ({', '.join(str(i) for i in ids)})")
    host = HOST_COLUMN[table]
    if table == "Event":
        parts.append(
            "| extend HostKey = Computer, EventID = toint(EventID), Channel = EventLog, "
            "Provider = Source, Fields = dynamic({})"
        )
    elif table == "SecurityEvent":
        parts.append(
            "| extend HostKey = Computer, EventID = toint(EventID), Channel = 'Security', "
            "Provider = 'Microsoft-Windows-Security-Auditing', Fields = pack_all(true)"
        )
    else:
        parts.append(
            f"| extend HostKey = {host}, EventID = int(null), Channel = '', Provider = '', "
            "EventData = '', Fields = pack_all(true)"
        )
    parts.append(
        "| project Time = TimeGenerated, HostKey, EventID, Channel, Provider, EventData, Fields"
    )
    return " ".join(parts)


def hosts_query(start: datetime, end: datetime) -> str:
    """Known hosts from MDE inventory and the AMA heartbeat."""
    tf = time_filter(start, end)
    return (
        "union isfuzzy=true "
        f"(DeviceInfo {tf} | summarize arg_max(TimeGenerated, *) by DeviceId "
        "| project Name = DeviceName, DeviceId, "
        "AadDeviceId = tostring(column_ifexists('AadDeviceId', '')), "
        "DeviceType = tostring(column_ifexists('DeviceType', '')), "
        # VERIFY-IN-LAB: column name for manual device tags in DeviceInfo.
        "Tags = tostring(column_ifexists('DeviceManualTags', '')), Ip = ''), "
        f"(Heartbeat {tf} | summarize arg_max(TimeGenerated, *) by Computer "
        "| project Name = Computer, DeviceId = '', AadDeviceId = '', DeviceType = '', Tags = '', "
        "Ip = tostring(ComputerIP)), "
        f"(DeviceNetworkInfo {tf} | summarize arg_max(TimeGenerated, *) by DeviceId "
        "| mv-expand IPAddresses | extend Ip = tostring(IPAddresses.IPAddress) "
        "| project Name = DeviceName, DeviceId, AadDeviceId = '', DeviceType = '', Tags = '', Ip)"
    )


def ip_claims_query(start: datetime, end: datetime, window_minutes: int) -> str:
    """Time-stamped IP claims (``Time, Name, Ip, Source``) for ``HostMap``, one per window.

    VERIFY-IN-LAB: DeviceNetworkInfo reporting cadence and the IPAddresses element names;
    Heartbeat.ComputerIP is the address AMA reports, which can be a NAT address.
    """
    tf = time_filter(start, end)
    b = _bin(window_minutes)
    return (
        "union isfuzzy=true "
        f"(DeviceNetworkInfo {tf} | mv-expand IPAddresses "
        "| extend Ip = tostring(IPAddresses.IPAddress) "
        f"| summarize by Time = {b}, Name = DeviceName, Ip, Source = 'DeviceNetworkInfo'), "
        f"(Heartbeat {tf} "
        f"| summarize by Time = {b}, Name = Computer, Ip = tostring(ComputerIP), "
        "Source = 'Heartbeat') "
        "| where isnotempty(Ip) | project Time, Name, Ip, Source"
    )


TABLE_PROBES: tuple[str, ...] = (
    "DeviceInfo",
    "DeviceEvents",
    "SecurityEvent",
    "Event",
    "Heartbeat",
    "CommonSecurityLog",
    "DnsEvents",
    "SigninLogs",
    "IdentityLogonEvents",
)


def table_presence_query(tables: Iterable[str] = TABLE_PROBES) -> str:
    """Which tables have data in the last day (missing tables are tolerated)."""
    names = [t for t in tables if _SAFE_NAME.match(t)]
    legs = ", ".join(
        f"({t} | where TimeGenerated > ago(1d) | take 1 | project Table = '{t}')" for t in names
    )
    return f"union isfuzzy=true {legs} | distinct Table"


def channel_presence_query() -> str:
    """Which event channels arrive through AMA (Defender Operational, Sysmon, ...)."""
    return (
        "Event | where TimeGenerated > ago(1d) | summarize Rows = count() by EventLog, Source "
        "| project EventLog, Source, Rows"
    )


LAG_TABLES: tuple[str, ...] = (*EDR_TABLES, "DeviceInfo", "SecurityEvent", "Event", "Heartbeat")


def ingestion_lag_query(hours: int = 24, tables: Iterable[str] = LAG_TABLES) -> str:
    """Per table: how long rows take to land (``ingestion_time() - TimeGenerated``), in seconds.

    Heartbeat windows newer than the p95 here are half-ingested; ``heartbeat.ingestion_lag_minutes``
    should sit above it.
    """
    names = [t for t in tables if _SAFE_NAME.match(t)]
    legs = ", ".join(
        f"({t} | where TimeGenerated > ago({int(hours)}h) "
        f"| extend LagS = datetime_diff('second', ingestion_time(), TimeGenerated) "
        f"| summarize Rows = count(), P50 = percentile(LagS, 50), P95 = percentile(LagS, 95), "
        f"P99 = percentile(LagS, 99), MaxS = max(LagS) | extend Table = '{t}')"
        for t in names
    )
    return (
        f"union isfuzzy=true {legs} | project Table, Rows, P50, P95, P99, MaxS | order by P95 desc"
    )


def table_freshness_query(tables: Iterable[str]) -> str:
    """Per table: the newest row's time (rule health, v8). Missing tables are tolerated.

    The caller's time range bounds the scan; an empty table yields no row.
    """
    names = [t for t in tables if _SAFE_NAME.match(t)]
    legs = ", ".join(
        f"({t} | summarize LastSeen = max(TimeGenerated) | where isnotnull(LastSeen) "
        f"| extend Table = '{t}')"
        for t in names
    )
    return f"union isfuzzy=true {legs} | project Table, LastSeen"
