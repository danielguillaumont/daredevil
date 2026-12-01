"""Echolocation engine (BUILD_PLAN §6.2) and DD-001 edge cases."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from daredevil.config import EcholocationConfig, HostMapConfig, Settings, detections_dir
from daredevil.config import fixtures_dir as fixtures_root
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.models import Finding, SenseReading, TelemetryEvent
from daredevil.senses import echolocation as echo
from daredevil.sources import FixtureSource

T = datetime(2026, 11, 9, 14, 0, tzinfo=UTC)
W = timedelta(minutes=15)
CFG = EcholocationConfig()
HOST = "WIN11-LAB-02"


def reading(sense: str, count: int, p10: float | None = 10.0, conf: float = 1.0) -> SenseReading:
    return SenseReading(
        host_id=HOST,
        sense=sense,  # type: ignore[arg-type]
        window_start=T,
        event_count=count,
        baseline_p10=p10,
        mapping_confidence=conf,
    )


def test_sense_state_floor_and_mapping_confidence() -> None:
    assert echo.sense_state(reading("dns", 10), CFG).active
    assert not echo.sense_state(reading("dns", 9), CFG).active
    assert echo.sense_state(reading("identity", 1, p10=0.2), CFG).active  # floor is at least 1
    assert echo.sense_state(reading("identity", 1, p10=None), CFG).active
    assert not echo.sense_state(reading("identity", 0, p10=None), CFG).active
    stale = echo.sense_state(reading("dns", 500, conf=0.65), CFG)
    assert not stale.active
    assert stale.evidence() == {"observed": 0, "floor": 10.0, "mapping_confidence": 0.65}


def deviceinfo(t: datetime, state: str) -> TelemetryEvent:
    return TelemetryEvent(
        time=t, host_id=HOST, table="DeviceInfo", fields={"SensorHealthState": state}
    )


def test_sensor_health_carries_forward_until_healthy() -> None:
    events = [
        deviceinfo(T - 3 * W, "Active"),
        deviceinfo(T + W / 2, "Impaired communications"),
        deviceinfo(T + 3 * W, "Active"),
        deviceinfo(T, ""),
        TelemetryEvent(time=T, host_id=HOST, table="DeviceEvents"),
    ]
    reports = echo.sensor_health(events)[HOST]
    assert len(reports) == 3
    healthy = CFG.healthy_sensor_states
    assert echo.unhealthy_state(reports, T, healthy) is None
    assert echo.unhealthy_state(reports, T + W, healthy) == "Impaired communications"
    assert echo.unhealthy_state(reports, T + 2 * W, healthy) == "Impaired communications"
    assert echo.unhealthy_state(reports, T + 3 * W, healthy) == "Impaired communications"
    assert echo.unhealthy_state(reports, T + 4 * W, healthy) is None
    assert echo.unhealthy_state([], T, healthy) is None


def states(pattern: str, *, gap: bool = True) -> list[echo.WindowState]:
    """'B' blinded (EDR silent, 2 senses), 'S' EDR silent but host quiet, '.' EDR fine."""
    out = []
    for i, ch in enumerate(pattern):
        active = ("dns", "network") if ch == "B" else ()
        out.append(
            echo.WindowState(
                host_id=HOST,
                window=T + i * W,
                edr_reasons=("EDR heartbeat gap",) if ch in "BS" and gap else (),
                senses=(),
                active=active,
            )
        )
    return out


def test_episodes_and_blinded_runs() -> None:
    eps = echo.episodes(states("SSBSBB.BB"), 15)
    assert [len(e.windows) for e in eps] == [6, 2]
    first, second = eps
    run = first.blinded_run(CFG)
    assert [s.window for s in run] == [T + 4 * W, T + 5 * W]  # a lone B is not enough
    assert len(second.blinded_run(CFG)) == 2
    # After the first qualifying run, later blinded windows in the episode are kept.
    long = echo.episodes(states("BBSSB"), 15)[0].blinded_run(CFG)
    assert [s.window for s in long] == [T, T + W, T + 4 * W]
    assert echo.episodes(states("BB", gap=False), 15) == []
    assert echo.episodes(states("SSSS"), 15)[0].blinded_run(CFG) == []


def finding(detection: str, module: str, minutes: int, host: str = HOST) -> Finding:
    t = T + timedelta(minutes=minutes)
    return Finding(
        detection_id=detection,
        title=detection,
        host_id=host,
        severity="high",
        confidence=0.9,
        family="silence",
        module=module,  # type: ignore[arg-type]
        attack=("T1685",),
        first_seen=t,
        last_seen=t,
    )


def test_related_findings_and_confidence() -> None:
    prior = [
        finding("DD-003", "tripwire", -50),
        finding("DD-007", "scent", 30),
        finding("DD-008", "tripwire", -61),  # too early
        finding("DD-002", "heartbeat", 0),  # not a Tripwire / Scent finding
        finding("DD-009", "tripwire", 0, host="WIN11-LAB-01"),
        finding("DD-013", "tripwire", 120),  # after the episode
    ]
    related = echo.related_findings(prior, HOST, T, T + 2 * 60 * timedelta(minutes=1), CFG)
    assert [f.detection_id for f in related] == ["DD-003", "DD-007"]
    assert echo.confidence(2, False, CFG) == 0.65
    assert echo.confidence(4, False, CFG) == 0.95
    assert echo.confidence(4, True, CFG) == CFG.max_confidence


SETTINGS = Settings()
DD001 = [d for d in load_detections(detections_dir(SETTINGS)) if d.id == "DD-001"]


def hunt(source: FixtureSource, settings: Settings = SETTINGS) -> list[Finding]:
    start, end = hunt_window(source, timedelta(hours=24))
    return run_detections(source, settings, DD001, start, end, raise_errors=True).findings


def test_static_ip_mapping_would_blame_the_sleeping_laptop() -> None:
    """Control for ``vpn_ip_reuse``: trusting the IP indefinitely produces the false positive."""
    path = fixtures_root(SETTINGS) / "vpn_ip_reuse"
    assert hunt(FixtureSource(path, hostmap=SETTINGS.hostmap)) == []
    naive = HostMapConfig(ip_fresh_minutes=24 * 60, ip_window_minutes=24 * 60)
    [blamed] = hunt(FixtureSource(path, hostmap=naive))
    assert blamed.host_id == "WIN11-LAB-01"
    assert set(blamed.senses_active) == {"dns", "network"}


def test_blinded_finding_shape() -> None:
    [hit] = hunt(FixtureSource(fixtures_root(SETTINGS) / "blinded_wfp"))
    assert hit.severity == "high"  # DD-001 alone: no Tripwire finding to escalate on
    assert hit.senses_silent == ("edr",)
    assert {"network", "dns"} <= set(hit.senses_active)
    kinds = [e["type"] for e in hit.evidence]
    assert kinds[0] == "echolocation"
    # DD-003 is not in this run's detection list, so nothing is related here.
    assert "related_finding" not in kinds
    full = run_detections(
        FixtureSource(fixtures_root(SETTINGS) / "blinded_wfp"),
        SETTINGS,
        load_detections(detections_dir(SETTINGS)),
        *hunt_window(FixtureSource(fixtures_root(SETTINGS) / "blinded_wfp"), timedelta(hours=24)),
        raise_errors=True,
    )
    [dd001] = [f for f in full.findings if f.detection_id == "DD-001"]
    related = [e for e in dd001.evidence if e["type"] == "related_finding"]
    assert [e["detection_id"] for e in related] == ["DD-003"]
    assert dd001.severity == "critical"
    assert dd001.confidence == SETTINGS.echolocation.max_confidence
