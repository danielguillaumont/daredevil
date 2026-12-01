"""Heartbeat: has a stream gone quieter than its own baseline? (BUILD_PLAN §6.1)

A *stream* is one host and one sense, optionally narrowed to one event channel. For every
window the baseline is the p50 and p10 of the same stream over the previous ``baseline_days``,
taken from windows in the same slot (weekday vs weekend, same hour of day). With too little
history or too few samples in that slot the baseline falls back to all hours.

The most recent ``baseline_guard_hours`` are left out of the baseline so that a long outage
can't lower the bar it is measured against.

A window is *low* when its count is below ``max(p10 * p10_factor, min_floor)``. A stream whose
p10 at that time is under ``min_baseline_p10`` is too sparse to judge and is never low, which
is what keeps a laptop that is normally asleep at 07:45 from alerting. A *gap* is a run of at
least ``min_windows`` consecutive low windows.

Everything here is a pure function of readings and config.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from daredevil.config import HeartbeatConfig
from daredevil.models import SenseReading

StreamKey = tuple[str, str, str | None]
"""(host_id, sense, channel)."""


def stream_key(reading: SenseReading) -> StreamKey:
    return (reading.host_id, reading.sense, reading.channel)


def percentile(values: Sequence[float], q: float) -> float:
    """Linear-interpolated percentile, ``q`` in [0, 100] (same as numpy's default)."""
    if not values:
        raise ValueError("percentile of empty sequence")
    ordered = sorted(values)
    rank = (len(ordered) - 1) * q / 100
    low, high = math.floor(rank), math.ceil(rank)
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def slot(t: datetime) -> tuple[bool, int]:
    """Seasonal slot: (is_weekend, hour of day)."""
    return (t.weekday() >= 5, t.hour)


@dataclass(frozen=True)
class Baseline:
    p50: float
    p10: float
    samples: int
    seasonal: bool


def baseline(
    history: Sequence[SenseReading], window: datetime, cfg: HeartbeatConfig
) -> Baseline | None:
    """Baseline for ``window`` from one stream's earlier readings (any order).

    Returns ``None`` when the stream is not yet eligible: less than ``min_history_hours`` since
    its first non-zero reading, or no history in the look-back window.
    """
    lo = window - timedelta(days=cfg.baseline_days)
    first_seen = min(
        (r.window_start for r in history if r.event_count > 0 and lo <= r.window_start < window),
        default=None,
    )
    if first_seen is None or window - first_seen < timedelta(hours=cfg.min_history_hours):
        return None
    # Guard band: an ongoing outage must not drag its own baseline down.
    guard = window - timedelta(hours=cfg.baseline_guard_hours)
    past = [r for r in history if lo <= r.window_start < guard]
    if not past:
        return None
    span_days = (window - min(r.window_start for r in past)).total_seconds() / 86400
    if span_days >= cfg.fallback_history_days:
        wanted = slot(window)
        same_slot = [float(r.event_count) for r in past if slot(r.window_start) == wanted]
        if len(same_slot) >= cfg.min_seasonal_samples:
            return Baseline(
                p50=percentile(same_slot, 50),
                p10=percentile(same_slot, 10),
                samples=len(same_slot),
                seasonal=True,
            )
    counts = [float(r.event_count) for r in past]
    return Baseline(
        p50=percentile(counts, 50), p10=percentile(counts, 10), samples=len(counts), seasonal=False
    )


def threshold(reading: SenseReading, cfg: HeartbeatConfig) -> float | None:
    """The count below which this window is low, or ``None`` if it can't be judged."""
    if reading.baseline_p10 is None or reading.baseline_p10 < cfg.min_baseline_p10:
        return None
    return max(reading.baseline_p10 * cfg.p10_factor, cfg.min_floor)


def is_low(reading: SenseReading, cfg: HeartbeatConfig) -> bool:
    limit = threshold(reading, cfg)
    return limit is not None and reading.event_count < limit


def annotate(
    readings: Iterable[SenseReading], start: datetime, end: datetime, cfg: HeartbeatConfig
) -> dict[StreamKey, list[SenseReading]]:
    """Attach baselines to every reading in ``[start, end)``, grouped by stream, oldest first.

    ``readings`` must include the history before ``start`` (``baseline_days`` of it).
    """
    by_stream: dict[StreamKey, list[SenseReading]] = defaultdict(list)
    for reading in readings:
        by_stream[stream_key(reading)].append(reading)
    out: dict[StreamKey, list[SenseReading]] = {}
    for key, rows in by_stream.items():
        rows.sort(key=lambda r: r.window_start)
        annotated = []
        for reading in rows:
            if not start <= reading.window_start < end:
                continue
            base = baseline(rows, reading.window_start, cfg)
            annotated.append(
                reading.model_copy(
                    update={
                        "baseline_p50": None if base is None else round(base.p50, 2),
                        "baseline_p10": None if base is None else round(base.p10, 2),
                    }
                )
            )
        out[key] = annotated
    return out


@dataclass(frozen=True)
class Gap:
    """A run of consecutive low windows on one stream."""

    host_id: str
    sense: str
    channel: str | None
    windows: tuple[SenseReading, ...]
    window_minutes: int

    @property
    def start(self) -> datetime:
        return self.windows[0].window_start

    @property
    def last_window(self) -> datetime:
        return self.windows[-1].window_start

    @property
    def end(self) -> datetime:
        return self.last_window + timedelta(minutes=self.window_minutes)

    @property
    def observed(self) -> int:
        return sum(r.event_count for r in self.windows)

    @property
    def expected(self) -> float:
        return sum(r.baseline_p50 or 0.0 for r in self.windows)

    @property
    def stream(self) -> str:
        return f"{self.sense}:{self.channel}" if self.channel else self.sense

    def evidence(self) -> dict[str, object]:
        return {
            "type": "heartbeat_gap",
            "stream": self.stream,
            "gap_start": self.start.isoformat(),
            "gap_end": self.end.isoformat(),
            "windows": len(self.windows),
            "observed_events": self.observed,
            "expected_events_p50": round(self.expected, 1),
        }


def find_gaps(
    annotated: dict[StreamKey, list[SenseReading]],
    cfg: HeartbeatConfig,
    window_minutes: int,
) -> list[Gap]:
    """Runs of at least ``cfg.min_windows`` consecutive low windows, per stream."""
    step = timedelta(minutes=window_minutes)
    gaps: list[Gap] = []
    for (host_id, sense, channel), rows in annotated.items():
        run: list[SenseReading] = []
        for reading in [*rows, None]:
            low = reading is not None and is_low(reading, cfg)
            broken = (
                reading is None
                or not low
                or (run and reading.window_start - run[-1].window_start != step)
            )
            if run and broken:
                if len(run) >= cfg.min_windows:
                    gaps.append(Gap(host_id, sense, channel, tuple(run), window_minutes))
                run = []
            if low and reading is not None:
                run.append(reading)
    return sorted(gaps, key=lambda g: (g.start, g.host_id, g.stream))


def stream_gaps(
    readings: Iterable[SenseReading],
    start: datetime,
    end: datetime,
    cfg: HeartbeatConfig,
    window_minutes: int,
) -> list[Gap]:
    """Annotate and find gaps, looking ``gap_lookback_hours`` before ``start`` for true starts.

    Callers keep only gaps whose ``start`` falls inside their own hunt window.
    """
    lookback = start - timedelta(hours=cfg.gap_lookback_hours)
    return find_gaps(annotate(readings, lookback, end, cfg), cfg, window_minutes)


def index_by_window(
    readings: Iterable[SenseReading],
) -> dict[tuple[str, datetime], list[SenseReading]]:
    """Group whole-sense readings by (host, window) for cross-sense lookups."""
    index: dict[tuple[str, datetime], list[SenseReading]] = defaultdict(list)
    for r in readings:
        if r.channel is None:
            index[(r.host_id, r.window_start)].append(r)
    return index


def active_senses(window_readings: Iterable[SenseReading], exclude: str | None = None) -> list[str]:
    """Senses with at least one event among one host's readings for one window."""
    return sorted({r.sense for r in window_readings if r.sense != exclude and r.event_count > 0})
