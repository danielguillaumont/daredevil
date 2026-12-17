"""LogAnalyticsSource against a fake query runner. Nothing here reaches Azure."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from daredevil.sources import kql
from daredevil.sources.base import TelemetrySource
from daredevil.sources.loganalytics import LogAnalyticsSource, parse_event_data, short_host

NOW = datetime(2026, 11, 9, 16, 7, tzinfo=UTC)
W = timedelta(minutes=15)
T = datetime(2026, 11, 9, 15, 0, tzinfo=UTC)


class FakeRunner:
    def __init__(self, extra: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.queries: list[str] = []
        self.extra = extra or {}

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        self.queries.append(query)
        if query.startswith("union isfuzzy=true (DeviceInfo"):
            return [
                {"Name": "win11-lab-02.lab.daredevil.local", "DeviceId": "abc", "AadDeviceId": "",
                 "DeviceType": "Workstation", "Tags": '["daredevil-lab"]', "Ip": ""},
                {"Name": "WIN11-LAB-02", "DeviceId": "", "AadDeviceId": "", "DeviceType": "",
                 "Tags": "", "Ip": "10.20.0.22"},
                {"Name": "srv22-lab-dc.lab.daredevil.local", "DeviceId": "dc", "AadDeviceId": "x",
                 "DeviceType": "Server", "Tags": "a, b", "Ip": "not-an-ip"},
                {"Name": "", "DeviceId": "", "AadDeviceId": "", "DeviceType": "", "Tags": "",
                 "Ip": ""},
            ]  # fmt: skip
        for marker, rows in self.extra.items():
            if marker in query:
                return rows
        if "union DeviceEvents" in query:
            return [
                {"HostKey": "win11-lab-02.lab.daredevil.local", "Channel": "", "Window": T,
                 "Count": 500},
                {"HostKey": "unknown-host", "Channel": "", "Window": T, "Count": 9},
            ]  # fmt: skip
        if "_Im_Dns" in query:
            return [
                {"HostKey": "10.20.0.22", "Channel": "", "Window": T.isoformat(), "Count": 40},
                {"HostKey": "192.0.2.99", "Channel": "", "Window": T, "Count": 7},
            ]
        if "Channel = 'Security'" in query:
            return [
                {"HostKey": "WIN11-LAB-02", "Channel": "Security", "Window": T, "Count": 30},
                {"HostKey": "WIN11-LAB-02", "Channel": "System", "Window": T, "Count": 4},
            ]
        if "Source == 'Microsoft-Windows-Sysmon'" in query:
            return [
                {"HostKey": "WIN11-LAB-02", "Channel": kql.SYSMON_CHANNEL, "Window": T,
                 "Count": 12}
            ]  # fmt: skip
        return []


@pytest.fixture
def source() -> LogAnalyticsSource:
    return LogAnalyticsSource("ws", runner=FakeRunner(), now=NOW, timespan_hours=24)


def test_protocol_and_metadata(source: LogAnalyticsSource) -> None:
    assert isinstance(source, TelemetrySource)
    assert source.name == "loganalytics"
    assert source.simulated is False
    assert source.window_minutes == 15
    assert source.time_range() == (datetime(2026, 11, 8, 16, tzinfo=UTC), NOW.replace(minute=0))
    with pytest.raises(ValueError, match="workspace_id"):
        LogAnalyticsSource("")


def test_hosts_are_merged_and_normalised(source: LogAnalyticsSource) -> None:
    hosts = {h.host_id: h for h in source.hosts()}
    assert set(hosts) == {"WIN11-LAB-02", "SRV22-LAB-DC"}
    lab02 = hosts["WIN11-LAB-02"]
    assert lab02.ips == ("10.20.0.22",)
    assert lab02.tags == ("daredevil-lab",)
    assert lab02.device_id == "abc"
    assert lab02.fqdn == "win11-lab-02.lab.daredevil.local"
    assert hosts["SRV22-LAB-DC"].kind == "server"
    assert hosts["SRV22-LAB-DC"].tags == ("a", "b")
    assert source.hosts() is source.hosts()  # cached


def test_readings_zero_fill_and_resolve_ips(source: LogAnalyticsSource) -> None:
    rows = source.readings(T, T + 2 * W, host_id="WIN11-LAB-02", senses=["edr", "dns"])
    got = {(r.sense, r.window_start): r.event_count for r in rows}
    assert got[("edr", T)] == 500
    assert got[("dns", T)] == 40  # resolved from 10.20.0.22
    assert got[("edr", T + W)] == 0  # silence is zero, not missing
    everyone = source.readings(T, T + W, senses=["dns"])
    assert sum(r.event_count for r in everyone) == 40  # 192.0.2.99 belongs to nobody


def test_readings_by_channel(source: LogAnalyticsSource) -> None:
    rows = source.readings(T, T + W, host_id="WIN11-LAB-02", by_channel=True)
    by = {r.channel: (r.sense, r.event_count) for r in rows}
    assert by == {
        "Security": ("eventlog", 30),
        "System": ("eventlog", 4),
        kql.SYSMON_CHANNEL: ("sysmon", 12),
    }


def test_events_are_shaped_like_fixture_events() -> None:
    xml = (
        '<DataItem><EventData xmlns="x"><Data Name="New Value">v1</Data>'
        '<Data Name="Old Value">v0</Data></EventData></DataItem>'
    )
    runner = FakeRunner(
        {
            "Event | where TimeGenerated": [
                {"Time": T, "HostKey": "win11-lab-02.lab", "EventID": 5007,
                 "Channel": "Microsoft-Windows-Windows Defender/Operational",
                 "Provider": "Microsoft-Windows-Windows Defender", "EventData": xml,
                 "Fields": {}},
            ],
            "DnsEvents | where": [
                {"Time": T.isoformat(), "HostKey": "10.20.0.22", "EventID": None, "Channel": "",
                 "Provider": "", "EventData": "", "Fields": '{"Name": "wdcp.microsoft.com", '
                 '"TenantId": "drop-me"}'},
                {"Time": T, "HostKey": "10.9.9.9", "EventID": None, "Channel": "",
                 "Provider": "", "EventData": "", "Fields": "{}"},
            ],
        }
    )  # fmt: skip
    src = LogAnalyticsSource("ws", runner=runner, now=NOW)
    events = src.events(T, T + W, tables=["Event", "DnsEvents", "NotATable"], event_ids=[5007])
    assert [e.table for e in events] == ["Event", "DnsEvents"]
    defender, dns = events
    assert defender.event_id == 5007
    assert defender.fields == {"New Value": "v1", "Old Value": "v0"}
    assert defender.host_id == "WIN11-LAB-02"
    assert dns.fields == {"Name": "wdcp.microsoft.com"}
    assert dns.event_id is None
    assert any("EventID in (5007)" in q for q in runner.queries)
    assert src.events(T, T + W, host_id="SRV22-LAB-DC", tables=["Event"]) == []


def test_parse_event_data_handles_userdata_and_garbage() -> None:
    userdata = (
        "<UserData><LogFileCleared><SubjectUserName>labadmin</SubjectUserName>"
        "<Channel>System</Channel></LogFileCleared></UserData>"
    )
    assert parse_event_data(userdata) == {"SubjectUserName": "labadmin", "Channel": "System"}
    assert parse_event_data("") == {}
    assert parse_event_data("plain text") == {}
    assert parse_event_data("<broken") == {}


def test_kql_builders_are_injection_safe() -> None:
    with pytest.raises(ValueError, match="unsupported table"):
        kql.events_query("SecurityEvent | take 1", T, T + W)
    assert kql.kql_string('a"b') == '@"a""b"'
    query = kql.events_query("SecurityEvent", T, T + W, event_ids=[1102, 1102, 104])
    assert "EventID in (104, 1102)" in query
    assert "datetime(2026-11-09T15:00:00+00:00)" in query
    for sense in ("edr", "eventlog", "sysmon", "network", "dns", "identity"):
        text = kql.sense_counts(sense, T, T + W, 15)  # type: ignore[arg-type]
        assert text.endswith("| project HostKey, DeviceKey, Channel, Window, Count")
        assert "15m" in text
    presence = kql.table_presence_query(["SecurityEvent", "bad table"])
    assert "SecurityEvent" in presence
    assert "bad table" not in presence
    assert "EventLog" in kql.channel_presence_query()


def test_short_host() -> None:
    assert short_host("win11-lab-01.lab.daredevil.local") == "WIN11-LAB-01"
    assert short_host("") == ""


def test_control_plane_events_belong_to_the_azure_pseudo_host(tmp_path: Any) -> None:
    runner = FakeRunner(
        {
            "SentinelAudit | where": [
                {"Time": T, "HostKey": "AZURE", "EventID": None, "Channel": "", "Provider": "",
                 "EventData": "", "Fields": {"SentinelResourceName": "Daredevil DD-001"}},
            ],
        }
    )  # fmt: skip
    src = LogAnalyticsSource("ws", runner=runner, now=NOW)
    src.audit_queries(tmp_path / "queries.jsonl")
    events = src.events(T, T + W, tables=["SentinelAudit"])
    assert [(e.table, e.host_id) for e in events] == [("SentinelAudit", "AZURE")]
    assert src.events(T, T + W, host_id="WIN11-LAB-02", tables=["SentinelAudit"]) == []
    logged = (tmp_path / "queries.jsonl").read_text(encoding="utf-8")
    assert "SentinelAudit" in logged
