"""Committed fixtures must match the generator and tell the intended story."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from daredevil.sources import FixtureSource
from daredevil.sources.fixture import load_manifest
from tests.fixtures import gen

FIXTURES = Path(gen.__file__).parent


def test_committed_fixtures_match_generator() -> None:
    assert gen.main(["--out", str(FIXTURES), "--check"]) == 0, (
        "fixtures are stale: run `uv run python tests/fixtures/gen.py`"
    )


@pytest.mark.parametrize("name", ["baseline", gen.LONG_BASE, *gen.SCENARIOS])
def test_every_fixture_loads(name: str) -> None:
    source = FixtureSource(FIXTURES / name)
    manifest = load_manifest(FIXTURES / name)
    hosts = (
        sorted(gen.LONG_HOSTS)
        if name == gen.LONG_BASE or manifest.base == f"../{gen.LONG_BASE}"
        else ["SRV22-LAB-DC", "WIN11-LAB-01", "WIN11-LAB-02"]
    )
    if name in ("never_heard", "coverage_gaps"):  # v8: a domain-joined host with no EDR
        hosts = sorted([*hosts, gen.UNMANAGED])
    assert [h.host_id for h in source.hosts()] == hosts
    manifest = load_manifest(FIXTURES / name)
    assert manifest.simulated is True
    assert manifest.expect or manifest.expect_absent


def _edr(source: FixtureSource, host: str, hhmm: str) -> int:
    _, end = source.time_range()
    hours, minutes = (int(x) for x in hhmm.split(":"))
    t = end - timedelta(days=1) + timedelta(hours=hours, minutes=minutes)
    [reading] = source.readings(t, t + timedelta(minutes=15), host_id=host, senses=["edr"])
    return reading.event_count


def test_laptop_sleeps_at_night_and_desktop_does_not() -> None:
    base = FixtureSource(FIXTURES / "baseline")
    assert _edr(base, "WIN11-LAB-01", "03:00") == 0
    assert _edr(base, "WIN11-LAB-02", "03:00") > 0
    assert _edr(base, "WIN11-LAB-01", "14:00") > 100


def test_blinded_host_is_silent_only_on_edr() -> None:
    blinded = FixtureSource(FIXTURES / "blinded_wfp")
    _, end = blinded.time_range()
    t = end - timedelta(hours=8)  # 16:00 on the incident day
    readings = {
        r.sense: r.event_count
        for r in blinded.readings(t, t + timedelta(minutes=15), host_id="WIN11-LAB-02")
    }
    assert readings["edr"] == 0
    assert all(readings[s] > 0 for s in ("eventlog", "sysmon", "network", "dns", "identity"))
    assert not blinded.events(
        t - timedelta(hours=1), end, host_id="WIN11-LAB-02", tables=["DeviceInfo"]
    )


def test_sleeping_laptop_is_silent_on_every_sense() -> None:
    asleep = FixtureSource(FIXTURES / "laptop_sleep")
    _, end = asleep.time_range()
    t = end - timedelta(hours=10)  # 14:00
    readings = asleep.readings(t, t + timedelta(hours=1), host_id="WIN11-LAB-01")
    assert readings
    assert all(r.event_count == 0 for r in readings)
    assert asleep.events(t, t + timedelta(hours=1), host_id="WIN11-LAB-01") == []


def test_channel_mask_reduces_eventlog_total() -> None:
    base = FixtureSource(FIXTURES / "baseline")
    quiet = FixtureSource(FIXTURES / "etw_quiet")
    _, end = base.time_range()
    t = end - timedelta(hours=12)

    def totals(src: FixtureSource) -> tuple[int, int]:
        sense = src.readings(
            t, t + timedelta(minutes=15), host_id="WIN11-LAB-02", senses=["eventlog"]
        )[0].event_count
        channel = next(
            r.event_count
            for r in src.readings(
                t, t + timedelta(minutes=15), host_id="WIN11-LAB-02", by_channel=True
            )
            if r.channel == gen.CH_POWERSHELL
        )
        return sense, channel

    base_total, base_ps = totals(base)
    quiet_total, quiet_ps = totals(quiet)
    assert base_ps > 0
    assert quiet_ps == 0
    assert quiet_total == base_total - base_ps


def test_fake_driver_hash_is_labelled_fake() -> None:
    assert len(gen.FAKE_TEST_DRIVER_SHA256) == 64
    source = (FIXTURES / "gen.py").read_text(encoding="utf-8")
    assert "FAKE-TEST-DRIVER-NOT-A-REAL-HASH" in source
