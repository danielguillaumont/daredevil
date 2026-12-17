"""v6 stronger baselines: the reference floor, peer baselines, ingestion lag, device-ID keys,
DD-026 and the Phase 9 gate (slow poisoning and late ingestion)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from daredevil.config import HeartbeatConfig, Settings, detections_dir, fixtures_dir
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.models import SenseReading
from daredevil.senses import heartbeat as hb
from daredevil.sources import kql
from daredevil.sources.fixture import FixtureSource
from daredevil.sources.loganalytics import LogAnalyticsSource

W = timedelta(minutes=15)
END = datetime(2026, 11, 10, tzinfo=UTC)


def hunt(fixture: str, settings: Settings | None = None) -> set[tuple[str, str]]:
    settings = settings or Settings()
    source = FixtureSource(fixtures_dir(settings) / fixture, hostmap=settings.hostmap)
    detections = load_detections(detections_dir(settings))
    start, end = hunt_window(source, timedelta(hours=source.manifest.hunt_hours))
    result = run_detections(source, settings, detections, start, end, raise_errors=True)
    return {(f.detection_id, f.host_id) for f in result.findings}


def tuned(**heartbeat: Any) -> Settings:
    return Settings.model_validate({"heartbeat": heartbeat})


# --- Phase 9 gate -------------------------------------------------------------------------


def test_gate_slow_poisoning_is_caught_and_only_by_the_long_view() -> None:
    found = hunt("slow_fade")
    assert {("DD-026", "WIN11-LAB-02"), ("DD-002", "WIN11-LAB-02")} <= found
    # Without the 28-day reference the week-long baseline follows the fade down: blind.
    blind = hunt("slow_fade", tuned(long_horizon_days=0))
    assert not {d for d, _ in blind} & {"DD-001", "DD-002", "DD-026"}


def test_gate_late_ingestion_is_not_a_gap() -> None:
    assert not {d for d, _ in hunt("late_ingest")} & {"DD-001", "DD-002"}
    # Judge the half-ingested windows and the same data looks like a blinded host.
    eager = hunt("late_ingest", tuned(ingestion_lag_minutes=0))
    assert ("DD-002", "WIN11-LAB-02") in eager


@pytest.mark.parametrize("fixture", ["long_quiet", "quiet_fortnight", "baseline"])
def test_dd026_quiet_on_normal_and_idle_hosts(fixture: str) -> None:
    assert not {d for d, _ in hunt(fixture)} & {"DD-026"}


# --- the floor ------------------------------------------------------------------------------


def stream(counts: list[int], start: datetime, host: str = "H1") -> list[SenseReading]:
    return [
        SenseReading(host_id=host, sense="edr", window_start=start + i * W, event_count=c)
        for i, c in enumerate(counts)
    ]


def test_reference_floor_keeps_a_slot_eligible() -> None:
    cfg = HeartbeatConfig(long_horizon_days=28, baseline_days=7, min_seasonal_samples=2)
    day = timedelta(days=1)
    start = END - day
    # Same hour every day: 100 events for weeks, then the last week poisoned down to 2.
    rows = []
    for d in range(28, 0, -1):
        t = END - d * day + timedelta(hours=10)
        rows += stream([100 if d > 7 else 2], t)
    ref = hb.reference(rows, start, cfg)
    assert ref[hb.slot(END - day + timedelta(hours=10))] == (100.0, 100.0)
    annotated = hb.annotate(rows, start, END, cfg)
    (last,) = annotated[("H1", "edr", None)]
    assert last.baseline_p10 == 100.0  # not the poisoned week's 2
    assert hb.is_low(last, cfg)


def test_no_reference_without_long_horizon() -> None:
    cfg = HeartbeatConfig(long_horizon_days=0)
    assert hb.reference(stream([5] * 10, END - timedelta(days=20)), END, cfg) == {}


# --- peers ----------------------------------------------------------------------------------


def test_peer_fill_borrows_group_median_only_inside_named_groups() -> None:
    cfg = HeartbeatConfig(min_peers=2)
    t = END - W

    def r(host: str, p10: float | None) -> SenseReading:
        return SenseReading(
            host_id=host, sense="edr", window_start=t, event_count=0,
            baseline_p50=None if p10 is None else p10 * 2, baseline_p10=p10,
        )  # fmt: skip

    hosts = (("NEW", None), ("A", 40.0), ("B", 60.0), ("C", 50.0), ("LONE", None))
    annotated = {(h, "edr", None): [r(h, p)] for h, p in hosts}
    groups = {"NEW": "servers", "A": "servers", "B": "servers", "C": "servers"}
    filled = hb.peer_fill(annotated, groups, cfg)
    assert filled[("NEW", "edr", None)][0].baseline_p10 == 50.0
    assert filled[("LONE", "edr", None)][0].baseline_p10 is None  # default group: no peers
    off = hb.peer_fill(annotated, groups, HeartbeatConfig(peer_baseline=False))
    assert off[("NEW", "edr", None)][0].baseline_p10 is None
    few = hb.peer_fill(annotated, {"NEW": "g", "A": "g"}, cfg)
    assert few[("NEW", "edr", None)][0].baseline_p10 is None  # one peer is not enough


def test_new_host_with_silent_edr_is_judged_against_peers() -> None:
    """A host that never had a good baseline: its peers give it one, so DD-002 can fire."""
    cfg = HeartbeatConfig(min_windows=2, min_history_hours=48, baseline_guard_hours=0)
    hist_start = END - timedelta(days=4)
    n = int((END - hist_start) / W)
    peers = [*stream([80] * n, hist_start, "A"), *stream([90] * n, hist_start, "B")]
    newbie = stream([0] * 8, END - 8 * W, "NEW")
    gaps = hb.stream_gaps(
        [*peers, *newbie], END - 8 * W, END + 2 * W, cfg, 15, {"A": "g", "B": "g", "NEW": "g"}
    )
    assert [g.host_id for g in gaps] == ["NEW"]
    assert hb.stream_gaps([*peers, *newbie], END - 8 * W, END + 2 * W, cfg, 15) == []


# --- live: device IDs and lag ---------------------------------------------------------------


class Runner:
    def __init__(self) -> None:
        self.queries: list[str] = []

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        self.queries.append(query)
        t = END - W
        if query.startswith("union isfuzzy=true (DeviceInfo"):
            return [
                {"Name": "WIN11-NEW-NAME", "DeviceId": "dev-1", "AadDeviceId": "",
                 "DeviceType": "", "Tags": "", "Ip": ""},
            ]  # fmt: skip
        if "union DeviceEvents" in query:
            # Same device, renamed mid-window: both rows belong to one host by DeviceId.
            return [
                {"HostKey": "WIN11-OLD-NAME", "DeviceKey": "dev-1", "Channel": "", "Window": t,
                 "Count": 30},
                {"HostKey": "WIN11-NEW-NAME", "DeviceKey": "DEV-1", "Channel": "", "Window": t,
                 "Count": 12},
            ]  # fmt: skip
        if "ingestion_time()" in query:
            return [{"Table": "DeviceEvents", "Rows": 10, "P50": 60, "P95": 300, "P99": 900,
                     "MaxS": 1200}]  # fmt: skip
        return []


def test_live_readings_key_on_device_id() -> None:
    src = LogAnalyticsSource("ws", runner=Runner(), now=END, timespan_hours=24)
    rows = src.readings(END - W, END, senses=["edr"])
    assert [(r.host_id, r.event_count) for r in rows] == [("WIN11-NEW-NAME", 42)]


def test_ingestion_lag_query_and_source() -> None:
    query = kql.ingestion_lag_query(6, ["DeviceEvents", "Bad Table;drop"])
    assert "ingestion_time()" in query
    assert "ago(6h)" in query
    assert "Bad Table" not in query
    runner = Runner()
    src = LogAnalyticsSource("ws", runner=runner, now=END)
    assert src.ingestion_lag(6)[0]["P95"] == 300
