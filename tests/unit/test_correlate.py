"""Case correlation (BUILD_PLAN §6.4)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.correlate import case_id, correlate, timeline
from daredevil.models import Finding, Severity

T0 = datetime(2026, 11, 9, 13, 0, tzinfo=UTC)
WINDOW = timedelta(hours=2)
FIXTURES = "tests/fixtures"


def finding(
    detection: str,
    host: str = "WIN11-LAB-02",
    minutes: float = 0,
    *,
    duration: float = 0,
    severity: Severity = "high",
    attack: tuple[str, ...] = ("T1562.001",),
    family: str = "silence",
    evidence: tuple[dict[str, object], ...] = (),
) -> Finding:
    start = T0 + timedelta(minutes=minutes)
    return Finding.model_validate(
        {
            "detection_id": detection,
            "title": f"title {detection}",
            "host_id": host,
            "severity": severity,
            "confidence": 0.9,
            "family": family,
            "module": "tripwire",
            "attack": attack,
            "first_seen": start,
            "last_seen": start + timedelta(minutes=duration),
            "summary": f"summary {detection}",
            "evidence": evidence,
        }
    )


def test_findings_within_window_form_one_case() -> None:
    cases = correlate(
        [
            finding("DD-003", minutes=0, attack=("T1562.001",)),
            finding("DD-002", minutes=30, severity="medium", attack=("T1562.001", "T1489")),
            finding("DD-001", minutes=100, severity="critical", family="kill"),
        ],
        WINDOW,
    )
    assert len(cases) == 1
    case = cases[0]
    assert case.severity == "critical"
    assert case.attack == ("T1489", "T1562.001")
    assert case.families == ("silence", "kill")
    assert [f.detection_id for f in case.findings] == ["DD-003", "DD-002", "DD-001"]
    assert case.first_seen == T0
    assert case.last_seen == T0 + timedelta(minutes=100)


def test_gap_longer_than_window_starts_a_new_case() -> None:
    cases = correlate([finding("DD-003", minutes=0), finding("DD-010", minutes=121)], WINDOW)
    assert len(cases) == 2


def test_long_finding_keeps_the_case_open() -> None:
    # A heartbeat gap lasting 5 hours: a finding 4 hours later still belongs to it.
    cases = correlate(
        [finding("DD-002", minutes=0, duration=300), finding("DD-008", minutes=240)], WINDOW
    )
    assert len(cases) == 1
    assert cases[0].last_seen == T0 + timedelta(minutes=300)


def test_hosts_never_share_a_case_and_order_is_severity_then_time() -> None:
    cases = correlate(
        [
            finding("DD-010", host="WIN11-LAB-01", minutes=0, severity="medium"),
            finding("DD-003", host="WIN11-LAB-02", minutes=10),
            finding("DD-006", host="SRV22-LAB-DC", minutes=5),
        ],
        WINDOW,
    )
    assert [c.host_id for c in cases] == ["SRV22-LAB-DC", "WIN11-LAB-02", "WIN11-LAB-01"]


def test_case_id_is_stable_and_input_order_independent() -> None:
    a, b = finding("DD-003", minutes=0), finding("DD-002", minutes=20)
    first = correlate([a, b], WINDOW)[0]
    second = correlate([b, a], WINDOW)[0]
    assert first.case_id == second.case_id == case_id("WIN11-LAB-02", [a, b])
    assert first.case_id.startswith("C-")
    assert correlate([], WINDOW) == []


def test_timeline_interleaves_findings_and_evidence() -> None:
    evidence = (
        {"type": "event", "time": (T0 + timedelta(seconds=5)).isoformat(), "table": "SecurityEvent",
         "event_id": 5447},
        {"type": "event", "time": T0.isoformat(), "channel": "Application", "event_id": 15,
         "replay": True},
        {"type": "window"},  # no time: skipped
        {"type": "event", "time": "not a time"},
    )  # fmt: skip
    entries = timeline([finding("DD-003", evidence=evidence), finding("DD-002", minutes=1)])
    assert [e.source for e in entries] == [
        "DD-003 (tripwire)",
        "Application 15",
        "SecurityEvent 5447",
        "DD-002 (tripwire)",
    ]
    assert entries[1].description == "evidence for DD-003 (replay)"
    assert all(e.finding_id for e in entries)


def test_hunt_json_reports_cases_for_the_blinded_wfp_story() -> None:
    result = CliRunner().invoke(
        app, ["hunt", "--offline", f"{FIXTURES}/blinded_wfp", "--json"], catch_exceptions=False
    )
    payload = json.loads(result.stdout)
    cases = [c for c in payload["cases"] if c["host_id"] == "WIN11-LAB-02"]
    assert len(cases) == 1
    assert {"DD-003", "DD-002"} <= set(cases[0]["detections"])
    assert len(cases[0]["finding_ids"]) == len(
        [f for f in payload["findings"] if f["host_id"] == "WIN11-LAB-02"]
    )
    assert cases[0]["timeline"]


def test_hunt_table_shows_cases() -> None:
    result = CliRunner().invoke(app, ["hunt", "--offline", f"{FIXTURES}/svc_stop"])
    assert "case(s)" in result.stdout
    assert "WIN11-LAB-02" in result.stdout
