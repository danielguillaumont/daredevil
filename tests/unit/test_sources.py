import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from daredevil.config import Settings
from daredevil.models import TelemetryEvent
from daredevil.sources import (
    FixtureSource,
    LogAnalyticsSource,
    TelemetrySource,
    open_source,
)
from daredevil.sources.fixture import FixtureError

T0 = datetime(2026, 11, 2, tzinfo=UTC)
W = timedelta(minutes=15)


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def _manifest(directory: Path, **extra: str) -> None:
    lines = [f"name: {directory.name}", f"start: '{T0.isoformat()}'"]
    lines.append(f"end: '{(T0 + 4 * W).isoformat()}'")
    lines += [f"{k}: {v}" for k, v in extra.items()]
    (directory / "manifest.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def base_dir(tmp_path: Path) -> Path:
    d = tmp_path / "baseline"
    d.mkdir()
    _manifest(d)
    _write_jsonl(d / "hosts.jsonl", [{"host_id": "WIN11-LAB-01"}, {"host_id": "WIN11-LAB-02"}])
    _write_jsonl(
        d / "telemetry.jsonl",
        [
            {
                "host_id": "WIN11-LAB-01",
                "window_start": (T0 + i * W).isoformat(),
                "senses": {"edr": 100 + i, "dns": 10},
                "channels": {"Security": 40, "Microsoft-Windows-Sysmon/Operational": 5},
            }
            for i in range(3)  # window 3 missing on purpose -> zeros
        ],
    )
    _write_jsonl(
        d / "events.jsonl",
        [
            {
                "time": (T0 + W).isoformat(),
                "host_id": "WIN11-LAB-01",
                "table": "SecurityEvent",
                "event_id": 1102,
            },
            {
                "time": T0.isoformat(),
                "host_id": "WIN11-LAB-02",
                "table": "Event",
                "event_id": 104,
            },
        ],
    )
    return d


def test_fixture_source_satisfies_protocol(base_dir: Path) -> None:
    assert isinstance(FixtureSource(base_dir), TelemetrySource)


def test_readings_fill_missing_windows_with_zero(base_dir: Path) -> None:
    src = FixtureSource(base_dir)
    edr = src.readings(T0, T0 + 4 * W, host_id="WIN11-LAB-01", senses=["edr"])
    assert [r.event_count for r in edr] == [100, 101, 102, 0]
    silent = src.readings(T0, T0 + 4 * W, host_id="WIN11-LAB-02", senses=["edr"])
    assert [r.event_count for r in silent] == [0, 0, 0, 0]


def test_readings_clip_to_fixture_range_and_align(base_dir: Path) -> None:
    src = FixtureSource(base_dir)
    rows = src.readings(T0 - 10 * W, T0 + W + timedelta(minutes=1), host_id="WIN11-LAB-01")
    assert {r.window_start for r in rows} == {T0, T0 + W}
    later = src.readings(T0 + timedelta(minutes=5), T0 + 3 * W, senses=["dns"])
    assert sorted({r.window_start for r in later}) == [T0 + W, T0 + 2 * W]


def test_readings_by_channel(base_dir: Path) -> None:
    src = FixtureSource(base_dir)
    rows = src.readings(T0, T0 + W, host_id="WIN11-LAB-01", by_channel=True)
    by = {r.channel: r for r in rows}
    assert by["Security"].sense == "eventlog"
    assert by["Security"].event_count == 40
    assert by["Microsoft-Windows-Sysmon/Operational"].sense == "sysmon"
    only_sysmon = src.readings(T0, T0 + W, senses=["sysmon"], by_channel=True)
    assert [r.channel for r in only_sysmon] == ["Microsoft-Windows-Sysmon/Operational"]


def test_events_filters(base_dir: Path) -> None:
    src = FixtureSource(base_dir)
    everything = src.events(T0, T0 + 4 * W)
    assert [e.event_id for e in everything] == [104, 1102]  # sorted by time
    assert len(src.events(T0, T0 + 4 * W, host_id="WIN11-LAB-01")) == 1
    assert len(src.events(T0, T0 + 4 * W, tables=["Event"])) == 1
    assert len(src.events(T0, T0 + 4 * W, event_ids=[1102, 999])) == 1
    assert src.events(T0 + 2 * W, T0 + 4 * W) == []


def test_overlay_merges_counts_events_and_hosts(base_dir: Path, tmp_path: Path) -> None:
    overlay = tmp_path / "scenario"
    overlay.mkdir()
    _manifest(overlay, base="../baseline")
    _write_jsonl(
        overlay / "telemetry.jsonl",
        [{"host_id": "WIN11-LAB-01", "window_start": (T0 + W).isoformat(), "senses": {"edr": 0}}],
    )
    _write_jsonl(
        overlay / "hosts.jsonl", [{"host_id": "WIN11-LAB-02", "tags": ["daredevil-ignore"]}]
    )
    with gzip.open(overlay / "events.jsonl.gz", "wt", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"time": T0.isoformat(), "host_id": "WIN11-LAB-01", "table": "X", "event_id": 1}
            )
        )
    src = FixtureSource(overlay)
    assert src.name == "fixture:scenario"
    edr = src.readings(T0, T0 + 2 * W, host_id="WIN11-LAB-01", senses=["edr", "dns"])
    assert [(r.sense, r.event_count) for r in edr] == [
        ("edr", 100),
        ("dns", 10),
        ("edr", 0),
        ("dns", 10),
    ]
    assert len(src.events(T0, T0 + 4 * W)) == 3
    assert next(h for h in src.hosts() if h.host_id == "WIN11-LAB-02").tags == ("daredevil-ignore",)


def test_inject_marks_replay(base_dir: Path) -> None:
    src = FixtureSource(base_dir)
    added = src.inject(
        [TelemetryEvent(time=T0 + 2 * W, host_id="WIN11-LAB-02", table="Event", event_id=5001)]
    )
    assert added == 1
    replayed = src.events(T0, T0 + 4 * W, event_ids=[5001])
    assert replayed[0].replay is True


def test_fixture_errors(tmp_path: Path, base_dir: Path) -> None:
    with pytest.raises(FixtureError, match="not found"):
        FixtureSource(tmp_path / "nope")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(FixtureError, match="manifest"):
        FixtureSource(empty)
    (base_dir / "events.jsonl").write_text("{not json\n", encoding="utf-8")
    with pytest.raises(FixtureError, match="line 1"):
        FixtureSource(base_dir)


def test_overlay_cycle_detected(tmp_path: Path) -> None:
    d = tmp_path / "loop"
    d.mkdir()
    _manifest(d, base="../loop")
    with pytest.raises(FixtureError, match="cycle"):
        FixtureSource(d)


def test_open_source_selection(base_dir: Path) -> None:
    assert isinstance(open_source(Settings(), offline=base_dir), FixtureSource)
    live = open_source(Settings(live={"workspace_id": "ws"}))
    assert isinstance(live, LogAnalyticsSource)
    assert live.simulated is False
    with pytest.raises(ValueError, match="no telemetry source"):
        open_source(Settings())


def test_mask_zeroes_senses_channels_and_drops_events(base_dir: Path, tmp_path: Path) -> None:
    overlay = tmp_path / "masked"
    overlay.mkdir()
    (overlay / "manifest.yaml").write_text(
        "name: masked\n"
        f"start: '{T0.isoformat()}'\nend: '{(T0 + 4 * W).isoformat()}'\n"
        "base: ../baseline\n"
        "mask:\n"
        f"  - {{host_id: WIN11-LAB-01, start: '{(T0 + W).isoformat()}',"
        f" end: '{(T0 + 2 * W).isoformat()}', senses: [eventlog], tables: ['*']}}\n"
        f"  - {{host_id: WIN11-LAB-01, start: '{(T0 + 2 * W).isoformat()}',"
        f" end: '{(T0 + 3 * W).isoformat()}', senses: ['*']}}\n"
        f"  - {{host_id: WIN11-LAB-01, start: '{T0.isoformat()}',"
        f" end: '{(T0 + W).isoformat()}', senses: [sysmon]}}\n",
        encoding="utf-8",
    )
    src = FixtureSource(overlay)
    w1 = src.readings(T0 + W, T0 + 2 * W, host_id="WIN11-LAB-01", by_channel=True)
    assert {r.channel: r.event_count for r in w1}["Security"] == 0
    assert {r.channel: r.event_count for r in w1}["Microsoft-Windows-Sysmon/Operational"] == 5
    w2 = src.readings(T0 + 2 * W, T0 + 3 * W, host_id="WIN11-LAB-01")
    assert all(r.event_count == 0 for r in w2)
    w0 = src.readings(T0, T0 + W, host_id="WIN11-LAB-01", by_channel=True)
    assert {r.channel: r.event_count for r in w0}["Microsoft-Windows-Sysmon/Operational"] == 0
    assert src.events(T0, T0 + 4 * W, host_id="WIN11-LAB-01") == []
