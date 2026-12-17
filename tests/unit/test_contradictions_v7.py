"""v7 canaries and contradictions: DD-027, DD-028, DD-029, the read-only MDE API source and
the Phase 10 gate (a selectively blind EDR is caught, a powered-off host is not)."""

from __future__ import annotations

import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from daredevil.config import MdeApiConfig, Settings, detections_dir, fixtures_dir
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.models import TelemetryEvent
from daredevil.sources import mdeapi
from daredevil.sources.fixture import FixtureSource
from daredevil.sources.loganalytics import LogAnalyticsSource

from .test_loganalytics import FakeRunner

T = datetime(2026, 11, 9, 15, 0, tzinfo=UTC)
NOW = datetime(2026, 11, 9, 16, 7, tzinfo=UTC)


def hunt(fixture: str, settings: Settings | None = None) -> set[tuple[str, str]]:
    settings = settings or Settings()
    source = FixtureSource(fixtures_dir(settings) / fixture, hostmap=settings.hostmap)
    detections = load_detections(detections_dir(settings))
    start, end = hunt_window(source, timedelta(hours=source.manifest.hunt_hours))
    result = run_detections(source, settings, detections, start, end, raise_errors=True)
    return {(f.detection_id, f.host_id) for f in result.findings}


def reference(folder: str) -> ModuleType:
    path = detections_dir(Settings()) / folder / "reference.py"
    spec = importlib.util.spec_from_file_location(f"ref_{folder.replace('-', '_')}", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def contradictions(**kw: Any) -> Settings:
    return Settings.model_validate({"contradictions": kw})


# --- Phase 10 gate ------------------------------------------------------------------------


def test_gate_selective_blindness_is_caught_and_a_powered_off_host_is_not() -> None:
    blind = hunt("canary_blind")
    assert ("DD-027", "WIN11-LAB-02") in blind
    # The EDR's volume never drops, so no heartbeat rule can see it.
    assert not {d for d, _ in blind} & {"DD-001", "DD-002", "DD-026", "DD-029"}
    off = {d for d, _ in hunt("canary_off")}
    assert not off & {"DD-027", "DD-029", "DD-001", "DD-002"}


@pytest.mark.parametrize("fixture", ["canary_ok", "baseline", "real_isolation"])
def test_contradictions_quiet_when_everything_agrees(fixture: str) -> None:
    assert not {d for d, _ in hunt(fixture)} & {"DD-027", "DD-028", "DD-029"}


def test_phantom_isolation_and_healthy_but_unheard_fire() -> None:
    assert ("DD-028", "WIN11-LAB-02") in hunt("phantom_isolation")
    assert {("DD-029", "WIN11-LAB-02"), ("DD-002", "WIN11-LAB-02")} <= hunt("healthy_unheard")


def test_dd029_needs_a_healthy_report_inside_the_gap() -> None:
    # The same silence with a sensor that admits it is down is DD-001's case, not DD-029's.
    settings = Settings.model_validate({"echolocation": {"healthy_sensor_states": ["Never"]}})
    found = hunt("healthy_unheard", settings)
    assert ("DD-002", "WIN11-LAB-02") in found
    assert "DD-029" not in {d for d, _ in found}


# --- DD-027 -----------------------------------------------------------------------------------


def test_dd027_threshold_and_marker_change_the_verdict() -> None:
    patient = hunt("canary_blind", contradictions(canary_min_missed=200))
    assert "DD-027" not in {d for d, _ in patient}
    # A different marker: the canary is not recognised at all.
    other = hunt("canary_blind", contradictions(canary_marker="OTHER"))
    assert "DD-027" not in {d for d, _ in other}


def _proc(table: str, t: datetime, token: str) -> TelemetryEvent:
    cmd = f"cmd.exe /c rem {token}"
    fields = {
        "DeviceProcessEvents": {"FileName": "cmd.exe", "ProcessCommandLine": cmd},
        "Event": {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": cmd},
        "SecurityEvent": {"NewProcessName": r"C:\Windows\System32\cmd.exe", "CommandLine": cmd},
    }[table]
    extra: dict[str, Any] = {}
    if table == "Event":
        extra = {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational"}
    if table == "SecurityEvent":
        extra = {"event_id": 4688, "channel": "Security"}
    return TelemetryEvent(time=t, host_id="H", table=table, fields=fields, **extra)


def test_dd027_beats_groups_every_sense_by_token() -> None:
    ref = reference("DD-027-canary-unseen-by-edr")
    events = [
        _proc("Event", T, "DDCANARY-202611091500"),
        _proc("SecurityEvent", T, "DDCANARY-202611091500"),
        _proc("DeviceProcessEvents", T, "DDCANARY-202611091500"),
        _proc("Event", T + timedelta(minutes=15), "DDCANARY-202611091515"),
        _proc("Event", T, "NOTCANARY-202611091500"),
        _proc("Event", T, "DDCANARY-2026"),  # not a full beat stamp
    ]
    beats = ref.beats(events, "DDCANARY")
    assert set(beats["H"]) == {"202611091500", "202611091515"}
    assert beats["H"]["202611091500"][1] == {"Event", "SecurityEvent", "DeviceProcessEvents"}
    assert beats["H"]["202611091515"][1] == {"Event"}


# --- DD-028 ---------------------------------------------------------------------------------


def _action(t: datetime, kind: str, status: str = "Succeeded") -> TelemetryEvent:
    return TelemetryEvent(
        time=t, host_id="H", table="MdeMachineActions", fields={"type": kind, "status": status}
    )


def test_dd028_periods_open_on_succeeded_isolate_and_close_on_release() -> None:
    ref = reference("DD-028-phantom-isolation")
    end = T + timedelta(hours=5)
    spans = ref.periods(
        [
            _action(T, "Isolate", "Failed"),  # never held: not a period
            _action(T + timedelta(minutes=5), "Isolate"),
            _action(T + timedelta(minutes=6), "Isolate"),  # repeat while isolated
            _action(T + timedelta(hours=1), "Unisolate"),
            _action(T + timedelta(hours=2), "Unisolate"),  # release without isolation
            _action(T + timedelta(hours=3), "Isolate"),
        ],
        end,
    )
    assert [(a.time, until) for a, until in spans["H"]] == [
        (T + timedelta(minutes=5), T + timedelta(hours=1)),
        (T + timedelta(hours=3), end),
    ]


def test_dd028_threshold_and_grace() -> None:
    assert "DD-028" not in {
        d for d, _ in hunt("phantom_isolation", contradictions(isolation_min_queries=50))
    }
    # With no grace, the lookups queued before the filters landed count in real_isolation, but
    # two are still under the default threshold of three.
    assert "DD-028" not in {
        d for d, _ in hunt("real_isolation", contradictions(isolation_grace_minutes=0))
    }
    assert "DD-028" in {
        d
        for d, _ in hunt(
            "real_isolation", contradictions(isolation_grace_minutes=0, isolation_min_queries=2)
        )
    }


# --- the read-only MDE API ---------------------------------------------------------------


ACTION = {
    "id": "a1",
    "type": "Isolate",
    "status": "Succeeded",
    "machineId": "abc",
    "computerDnsName": "win11-lab-02.lab.daredevil.local",
    "requestor": "soc@lab.example",
    "creationDateTimeUtc": "2026-11-09T15:00:00Z",
    "lastUpdateDateTimeUtc": "2026-11-09T15:00:40Z",
    "comment": "not kept",
}


def test_to_event_shapes_an_action_and_skips_incomplete_ones() -> None:
    event = mdeapi.to_event(ACTION)
    assert event is not None
    assert event.table == "MdeMachineActions"
    assert event.host_id == "WIN11-LAB-02"
    assert event.time == datetime(2026, 11, 9, 15, 0, 40, tzinfo=UTC)
    assert "comment" not in event.fields
    assert mdeapi.to_event({"type": "Isolate"}) is None


def test_machine_actions_pages_within_the_api_host_and_filters_by_time() -> None:
    cfg = MdeApiConfig(enabled=True, base_url="https://api.example.test")
    calls: list[str] = []
    later = {**ACTION, "id": "a2", "lastUpdateDateTimeUtc": "2026-11-10T09:00:00Z"}

    def get(url: str, token: str, timeout: int) -> dict[str, Any]:
        calls.append(url)
        assert token == "tok"
        if len(calls) == 1:
            return {"value": [ACTION], "@odata.nextLink": "https://api.example.test/next"}
        return {"value": [later]}

    client = mdeapi.MachineActions(cfg, token=lambda: "tok", get=get)
    events = client.events(T, T + timedelta(hours=2))
    assert [e.fields["id"] for e in events] == ["a1"]
    assert calls[0].startswith("https://api.example.test/api/machineactions?")
    assert "Isolate" in calls[0]

    def evil(url: str, token: str, timeout: int) -> dict[str, Any]:
        return {"value": [], "@odata.nextLink": "https://elsewhere.example/steal"}

    with pytest.raises(ValueError, match="another host"):
        mdeapi.MachineActions(cfg, token=lambda: "tok", get=evil).events(T, NOW)


def test_http_get_json_refuses_plain_http() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        mdeapi.http_get_json("http://api.example.test/x", "tok", 5)


def test_loganalytics_serves_machine_actions_from_the_api() -> None:
    cfg = MdeApiConfig(enabled=True, base_url="https://api.example.test")
    client = mdeapi.MachineActions(cfg, token=lambda: "t", get=lambda u, t, s: {"value": [ACTION]})
    src = LogAnalyticsSource("ws", runner=FakeRunner(), now=NOW, timespan_hours=24)
    assert src.events(T, NOW, tables=["MdeMachineActions"]) == []  # not enabled: nothing
    src.use_machine_actions(client)
    events = src.events(T, NOW, tables=["MdeMachineActions"])
    assert [(e.host_id, e.fields["type"]) for e in events] == [("WIN11-LAB-02", "Isolate")]
    assert src.events(T, NOW, host_id="SRV22-LAB-DC", tables=["MdeMachineActions"]) == []


def test_canary_scripts_and_config_agree() -> None:
    settings = Settings()
    root = Path(__file__).resolve().parents[2] / "deploy" / "canary"
    invoke = (root / "Invoke-DaredevilCanary.ps1").read_text(encoding="utf-8")
    assert f"$Marker = '{settings.contradictions.canary_marker}'" in invoke
    assert f"$IntervalMinutes = {settings.contradictions.canary_interval_minutes}" in invoke
    for script in root.glob("*.ps1"):
        text = script.read_text(encoding="utf-8")
        assert "SupportsShouldProcess" in text
        assert "Set-StrictMode -Version Latest" in text
