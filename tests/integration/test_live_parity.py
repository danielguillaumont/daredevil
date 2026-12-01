"""Live parity: reference implementations vs a real workspace (DAREDEVIL_LIVE=1 only).

LIVE-PENDING: needs a Sentinel workspace seeded with lab telemetry. These tests never run in
CI or offline; they are skipped unless DAREDEVIL_LIVE=1 and DAREDEVIL_WORKSPACE_ID are set.
"""

from __future__ import annotations

import os
from datetime import timedelta

import pytest

from daredevil.config import detections_dir, load_settings
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.sources import LogAnalyticsSource, open_source

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def live_source() -> LogAnalyticsSource:
    settings = load_settings()
    if not settings.live.workspace_id:
        pytest.skip("DAREDEVIL_WORKSPACE_ID not set")
    source = open_source(settings)
    assert isinstance(source, LogAnalyticsSource)
    return source


def test_workspace_has_lab_hosts(live_source: LogAnalyticsSource) -> None:
    hosts = {h.host_id for h in live_source.hosts()}
    assert hosts & {"WIN11-LAB-01", "WIN11-LAB-02"}, hosts


def test_readings_are_zero_filled(live_source: LogAnalyticsSource) -> None:
    start, end = hunt_window(live_source, timedelta(hours=2))
    readings = live_source.readings(start, end, senses=["edr"])
    windows = {r.window_start for r in readings}
    assert len(windows) == 8


def test_reference_hunt_runs_live(live_source: LogAnalyticsSource) -> None:
    settings = load_settings()
    start, end = hunt_window(live_source, timedelta(hours=float(os.environ.get("HOURS", "24"))))
    detections = load_detections(detections_dir(settings))
    result = run_detections(live_source, settings, detections, start, end)
    assert result.errors == {}
