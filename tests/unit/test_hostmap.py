"""Host identity resolution (BUILD_PLAN §3.2)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from daredevil.config import HostMapConfig
from daredevil.models import Host
from daredevil.sources import FixtureSource
from daredevil.sources.hostmap import HostMap, IdentityFact, short_host
from daredevil.sources.loganalytics import LogAnalyticsSource

T = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)
M = timedelta(minutes=1)
LAPTOP = Host(
    host_id="WIN11-LAB-01",
    fqdn="win11-lab-01.lab.daredevil.local",
    device_id="c50d53ee",
    aad_device_id="9F44932A-FED4-BE66-C14E-E2A3CE7A91F4",
    ips=("10.20.0.21",),
    kind="laptop",
)
DESKTOP = Host(host_id="WIN11-LAB-02", ips=("10.20.0.22",))


def claim(host: str, ip: str, minutes: int) -> IdentityFact:
    return IdentityFact(
        time=T + minutes * M, host_id=host, kind="ip", value=ip, source="DeviceNetworkInfo"
    )


def test_short_host() -> None:
    assert short_host("win11-lab-02.lab.example") == "WIN11-LAB-02"
    assert short_host("LAB\\win11-lab-02") == "WIN11-LAB-02"
    assert short_host("") == ""


def test_exact_keys_and_names() -> None:
    hm = HostMap([LAPTOP, DESKTOP])
    assert hm.resolve("C50D53EE").confidence == 1.0
    aad = hm.resolve("9f44932a-fed4-be66-c14e-e2a3ce7a91f4")
    assert (aad.host_id, aad.confidence) == ("WIN11-LAB-01", 0.95)
    assert hm.resolve("WIN11-LAB-01.lab.daredevil.local").confidence == 0.95
    assert hm.resolve("win11-lab-02.other.domain").confidence == 0.9
    unknown = hm.resolve("guest-pc")
    assert (unknown.host_id, unknown.confidence) == ("GUEST-PC", 0.5)
    assert not hm.resolve("  ").resolved


def test_ip_claims_are_time_bound() -> None:
    cfg = HostMapConfig()
    hm = HostMap([LAPTOP, DESKTOP], [claim("WIN11-LAB-01", "10.8.0.23", 0)], cfg)
    fresh = hm.resolve("10.8.0.23", T + 10 * M)
    assert (fresh.host_id, fresh.confidence) == ("WIN11-LAB-01", cfg.ip_fresh)
    stale = hm.resolve("10.8.0.23", T + 90 * M)
    assert (stale.host_id, stale.confidence) == ("WIN11-LAB-01", cfg.ip_stale)
    gone = hm.resolve("10.8.0.23", T + 3 * 60 * M)
    assert not gone.resolved
    assert "not claimed near this time" in gone.reason
    # A claim shortly *after* the row still counts (reporting lag).
    assert hm.resolve("10.8.0.23", T - 5 * M).host_id == "WIN11-LAB-01"


def test_reused_ip_goes_to_latest_claimant_with_low_confidence() -> None:
    cfg = HostMapConfig()
    facts = [claim("WIN11-LAB-01", "10.8.0.23", 0), claim("WIN11-LAB-02", "10.8.0.23", 40)]
    hm = HostMap([LAPTOP, DESKTOP], facts, cfg)
    res = hm.resolve("10.8.0.23", T + 50 * M)
    assert (res.host_id, res.confidence) == ("WIN11-LAB-02", cfg.ip_shared)
    assert "also claimed by WIN11-LAB-01" in res.reason
    assert hm.resolve("10.8.0.23", T + 20 * M).host_id == "WIN11-LAB-01"


def test_inventory_ips_and_attribute_threshold() -> None:
    cfg = HostMapConfig(min_confidence=0.7)
    hm = HostMap([LAPTOP, DESKTOP, Host(host_id="X", ips=("10.20.0.22",))], [], cfg)
    assert hm.resolve("10.20.0.21").confidence == cfg.ip_static
    assert hm.resolve("10.20.0.21", T).host_id == "WIN11-LAB-01"  # no timed claims at all
    assert not hm.resolve("10.20.0.22").resolved  # listed for two hosts
    assert not hm.resolve("192.0.2.1").resolved
    dropped = hm.attribute("10.20.0.21")
    assert dropped.host_id is None
    assert dropped.confidence == cfg.ip_static
    assert hm.attribute("WIN11-LAB-01").host_id == "WIN11-LAB-01"


def _jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(r, default=str) + "\n" for r in rows), encoding="utf-8")


@pytest.fixture
def reuse_fixture(tmp_path: Path) -> Path:
    (tmp_path / "manifest.yaml").write_text(
        yaml.safe_dump(
            {"name": "reuse", "start": T.isoformat(), "end": (T + 4 * 60 * M).isoformat()}
        ),
        encoding="utf-8",
    )
    _jsonl(tmp_path / "hosts.jsonl", [LAPTOP.model_dump(), DESKTOP.model_dump()])
    _jsonl(
        tmp_path / "identities.jsonl",
        [claim("WIN11-LAB-01", "10.8.0.23", 0).model_dump(mode="json")],
    )
    _jsonl(
        tmp_path / "observations.jsonl",
        [
            {"window_start": T.isoformat(), "sense": "dns", "key": "10.8.0.23", "count": 30},
            {"window_start": T.isoformat(), "sense": "dns", "key": "WIN11-LAB-01", "count": 5},
            {"window_start": (T + 90 * M).isoformat(), "sense": "dns", "key": "10.8.0.23",
             "count": 12},
            {"window_start": (T + 180 * M).isoformat(), "sense": "dns", "key": "10.8.0.23",
             "count": 9},
        ],
    )  # fmt: skip
    return tmp_path


def test_fixture_observations_carry_mapping_confidence(reuse_fixture: Path) -> None:
    source = FixtureSource(reuse_fixture)
    dns = {
        r.window_start: r
        for r in source.readings(T, T + 4 * 60 * M, host_id="WIN11-LAB-01", senses=["dns"])
    }
    assert dns[T].event_count == 35
    assert dns[T].mapping_confidence == HostMapConfig().ip_fresh  # lowest of 0.85 and 0.9
    assert dns[T + 90 * M].event_count == 12
    assert dns[T + 90 * M].mapping_confidence == HostMapConfig().ip_stale
    assert dns[T + 180 * M].event_count == 0  # claim expired: nobody gets these rows
    assert dns[T + 15 * M].mapping_confidence == 1.0
    assert source.unattributed == 9
    strict = FixtureSource(reuse_fixture, hostmap=HostMapConfig(min_confidence=0.8))
    assert strict.unattributed == 21


class ClaimsRunner:
    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if query.startswith("union isfuzzy=true (DeviceInfo"):
            return [
                {"Name": "WIN11-LAB-01", "DeviceId": "a", "AadDeviceId": "", "DeviceType": "",
                 "Tags": "", "Ip": "10.8.0.23"},
                {"Name": "WIN11-LAB-02", "DeviceId": "b", "AadDeviceId": "", "DeviceType": "",
                 "Tags": "", "Ip": "10.20.0.22"},
            ]  # fmt: skip
        if query.startswith("union isfuzzy=true (DeviceNetworkInfo"):
            return [
                {"Time": T, "Name": "win11-lab-01.lab", "Ip": "10.8.0.23", "Source": "Heartbeat"},
                {"Time": T + 45 * M, "Name": "WIN11-LAB-02", "Ip": "10.8.0.23",
                 "Source": "DeviceNetworkInfo"},
                {"Time": T, "Name": "STRANGER", "Ip": "10.8.0.23", "Source": "Heartbeat"},
                {"Time": T, "Name": "WIN11-LAB-02", "Ip": "n/a", "Source": "Heartbeat"},
            ]  # fmt: skip
        if "_Im_Dns" in query:
            return [{"HostKey": "10.8.0.23", "Channel": "", "Window": T + 60 * M, "Count": 50}]
        return []


def test_live_source_uses_timed_ip_claims() -> None:
    src = LogAnalyticsSource("ws", runner=ClaimsRunner(), now=T + 4 * 60 * M, timespan_hours=4)
    rows = src.readings(T + 60 * M, T + 75 * M, senses=["dns"])
    by_host = {r.host_id: r for r in rows}
    # The inventory says 10.8.0.23 is the laptop's, but the desktop claimed it 15 min ago.
    assert by_host["WIN11-LAB-01"].event_count == 0
    assert by_host["WIN11-LAB-02"].event_count == 50
    assert by_host["WIN11-LAB-02"].mapping_confidence == HostMapConfig().ip_shared
    assert src.host_map() is src.host_map()
