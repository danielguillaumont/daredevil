from datetime import UTC, datetime, timedelta

import pytest

from daredevil.config import HeartbeatConfig
from daredevil.models import SenseReading
from daredevil.senses import heartbeat as hb

W = timedelta(minutes=15)
MONDAY = datetime(2026, 11, 9, tzinfo=UTC)
CFG = HeartbeatConfig()


def series(
    start: datetime, count_at: object, days: float, host: str = "H", sense: str = "edr"
) -> list[SenseReading]:
    out = []
    t = start
    while t < start + timedelta(days=days):
        n = count_at(t) if callable(count_at) else count_at
        out.append(SenseReading(host_id=host, sense=sense, window_start=t, event_count=n))  # type: ignore[arg-type]
        t += W
    return out


def test_percentile_matches_linear_interpolation() -> None:
    assert hb.percentile([1, 2, 3, 4, 5], 50) == 3
    assert hb.percentile([10, 20], 10) == pytest.approx(11)
    assert hb.percentile([7], 10) == 7
    with pytest.raises(ValueError, match="empty"):
        hb.percentile([], 50)


def test_slot_separates_weekend_and_hour() -> None:
    assert hb.slot(MONDAY.replace(hour=14)) == (False, 14)
    assert hb.slot(MONDAY - timedelta(days=1)) == (True, 0)


def test_baseline_needs_history() -> None:
    young = series(MONDAY - timedelta(hours=40), 100, days=40 / 24)
    assert hb.baseline(young, MONDAY, CFG) is None
    assert hb.baseline([], MONDAY, CFG) is None
    silent = series(MONDAY - timedelta(days=7), 0, days=7)
    assert hb.baseline(silent, MONDAY, CFG) is None


def test_baseline_is_seasonal_with_enough_history() -> None:
    def busy_days(t: datetime) -> int:
        return 0 if t.weekday() >= 5 else (500 if 9 <= t.hour < 17 else 50)

    history = series(MONDAY - timedelta(days=7), busy_days, days=7)
    noon = hb.baseline(history, MONDAY.replace(hour=12), CFG)
    assert noon is not None
    assert noon.seasonal
    assert noon.p10 == 500
    night = hb.baseline(history, MONDAY.replace(hour=3), CFG)
    assert night is not None
    assert night.p50 == 50


def test_baseline_falls_back_to_all_hours_when_history_is_short() -> None:
    cfg = HeartbeatConfig(min_history_hours=24, baseline_guard_hours=0)
    history = series(MONDAY - timedelta(days=2), lambda t: 100 if t.hour < 12 else 300, days=2)
    base = hb.baseline(history, MONDAY.replace(hour=1), cfg)
    assert base is not None
    assert not base.seasonal
    assert base.samples == len(history)


def test_baseline_falls_back_when_slot_is_thin() -> None:
    cfg = HeartbeatConfig(min_seasonal_samples=1000)
    history = series(MONDAY - timedelta(days=7), 100, days=7)
    base = hb.baseline(history, MONDAY, cfg)
    assert base is not None
    assert not base.seasonal


def test_guard_band_keeps_an_outage_out_of_its_own_baseline() -> None:
    outage_start = MONDAY + timedelta(hours=3)
    target = outage_start + 3 * W  # 03:45, same slot as the three silent windows before it

    def outage(t: datetime) -> int:
        return 0 if t >= outage_start else 400

    history = series(MONDAY - timedelta(days=7), outage, days=7.2)
    base = hb.baseline(history, target, CFG)
    assert base is not None
    assert base.p10 == 400
    unguarded = hb.baseline(history, target, HeartbeatConfig(baseline_guard_hours=0))
    assert unguarded is not None
    assert unguarded.p10 < 400
    assert hb.baseline(history, target, HeartbeatConfig(baseline_guard_hours=24 * 8)) is None


def _reading(count: int, p10: float | None, t: datetime = MONDAY) -> SenseReading:
    return SenseReading(
        host_id="H", sense="edr", window_start=t, event_count=count, baseline_p10=p10
    )


@pytest.mark.parametrize(
    ("count", "p10", "low"),
    [
        (0, 400.0, True),
        (99, 400.0, True),
        (100, 400.0, False),
        (0, 3.0, False),  # too sparse to judge
        (0, None, False),  # not eligible
        (0, 4.0, True),  # floor of 1 applies: max(4 * 0.25, 1) = 1
    ],
)
def test_is_low(count: int, p10: float | None, low: bool) -> None:
    assert hb.is_low(_reading(count, p10), CFG) is low


def test_find_gaps_needs_consecutive_low_windows() -> None:
    rows = [
        _reading(0, 400, MONDAY),
        _reading(500, 400, MONDAY + W),
        _reading(0, 400, MONDAY + 2 * W),
        _reading(0, 400, MONDAY + 3 * W),
        _reading(0, 400, MONDAY + 4 * W),
        # missing window at +5W breaks contiguity
        _reading(0, 400, MONDAY + 6 * W),
        _reading(0, 400, MONDAY + 7 * W),
    ]
    gaps = hb.find_gaps({("H", "edr", None): rows}, CFG, 15)
    assert [(g.start, len(g.windows)) for g in gaps] == [
        (MONDAY + 2 * W, 3),
        (MONDAY + 6 * W, 2),
    ]
    first = gaps[0]
    assert first.end == MONDAY + 5 * W
    assert first.stream == "edr"
    assert first.evidence()["windows"] == 3


def test_stream_gaps_end_to_end_and_channel_names() -> None:
    def blinded(t: datetime) -> int:
        return 0 if t >= MONDAY + timedelta(hours=14) else 300

    readings = series(MONDAY - timedelta(days=7), blinded, days=8, sense="eventlog")
    readings = [r.model_copy(update={"channel": "Security"}) for r in readings]
    gaps = hb.stream_gaps(readings, MONDAY, MONDAY + timedelta(days=1), CFG, 15)
    assert len(gaps) == 1
    assert gaps[0].start == MONDAY + timedelta(hours=14)
    assert gaps[0].stream == "eventlog:Security"
    assert gaps[0].expected > 0


def test_active_senses_and_index() -> None:
    rows = [
        SenseReading(host_id="H", sense="edr", window_start=MONDAY, event_count=0),
        SenseReading(host_id="H", sense="eventlog", window_start=MONDAY, event_count=5),
        SenseReading(host_id="H", sense="sysmon", window_start=MONDAY, event_count=3),
        SenseReading(host_id="H", sense="sysmon", window_start=MONDAY, event_count=3, channel="x"),
    ]
    index = hb.index_by_window(rows)
    assert len(index[("H", MONDAY)]) == 3
    assert hb.active_senses(index[("H", MONDAY)]) == ["eventlog", "sysmon"]
    assert hb.active_senses(index[("H", MONDAY)], exclude="sysmon") == ["eventlog"]
