"""Echolocation: is the host still busy on other senses while its EDR is silent? (BUILD_PLAN §6.2)

For every host and window::

    edr_silent   = sensor health is not healthy  OR  the EDR stream is in a heartbeat gap
    active_other = senses in echolocation.other_senses (network, dns, identity, eventlog) with
                   event_count >= max(1, baseline_p10) and a host mapping we trust
                   (mapping_confidence >= min_hostmap_confidence, ADR 0011)
    blinded      = edr_silent AND len(active_other) >= min_active_senses

A sleeping, rebooting or powered-off laptop is silent on *every* sense, so it is never blinded.
A host whose network activity is only known through a stale or reused IP doesn't count either.

Consecutive EDR-silent windows form an *episode*. An episode becomes one finding when it holds
at least ``min_windows`` consecutive blinded windows; the finding starts at the first of them.
That keeps a long outage to one finding even if the other senses dip at night.

Everything here is a pure function of readings, events, prior findings and config.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from daredevil.config import EcholocationConfig
from daredevil.models import Finding, SenseReading, TelemetryEvent

RELATED_MODULES = ("tripwire", "scent")


@dataclass(frozen=True)
class SenseState:
    sense: str
    count: int
    floor: float
    mapping_confidence: float

    @property
    def active(self) -> bool:
        return self.count >= self.floor

    def evidence(self) -> dict[str, Any]:
        return {
            "observed": self.count,
            "floor": round(self.floor, 1),
            "mapping_confidence": self.mapping_confidence,
        }


@dataclass(frozen=True)
class WindowState:
    host_id: str
    window: datetime
    edr_reasons: tuple[str, ...]
    senses: tuple[SenseState, ...]
    active: tuple[str, ...]

    @property
    def edr_silent(self) -> bool:
        return bool(self.edr_reasons)


@dataclass
class Episode:
    """Consecutive EDR-silent windows on one host."""

    host_id: str
    windows: list[WindowState] = field(default_factory=list)

    @property
    def start(self) -> datetime:
        return self.windows[0].window

    def blinded_run(self, cfg: EcholocationConfig) -> list[WindowState]:
        """Blinded windows from the first run of ``min_windows`` consecutive ones onwards."""
        run: list[WindowState] = []
        for i, state in enumerate(self.windows):
            if len(state.active) >= cfg.min_active_senses:
                run.append(state)
                if len(run) >= cfg.min_windows:
                    tail = [
                        s for s in self.windows[i + 1 :] if len(s.active) >= cfg.min_active_senses
                    ]
                    return run + tail
            else:
                run = []
        return []


def sensor_health(events: Iterable[TelemetryEvent]) -> dict[str, list[tuple[datetime, str]]]:
    """Per host, the ``SensorHealthState`` reports from ``DeviceInfo`` (oldest first).

    Rows with no state are skipped: no report is not the same as a bad report.
    """
    out: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    for event in events:
        if event.table != "DeviceInfo":
            continue
        state = str(event.fields.get("SensorHealthState") or "").strip()
        if state:
            out[event.host_id].append((event.time, state))
    for rows in out.values():
        rows.sort()
    return out


def unhealthy_state(
    reports: Sequence[tuple[datetime, str]], window_end: datetime, healthy: Sequence[str]
) -> str | None:
    """The last reported state before ``window_end`` if it is not a healthy one."""
    latest = None
    for t, state in reports:
        if t >= window_end:
            break
        latest = state
    if latest is None or latest.lower() in {h.lower() for h in healthy}:
        return None
    return latest


def sense_state(reading: SenseReading, cfg: EcholocationConfig) -> SenseState:
    floor = max(1.0, reading.baseline_p10 or 0.0)
    confident = reading.mapping_confidence >= cfg.min_hostmap_confidence
    # A sense whose rows we can't confidently attribute to this host is not evidence of life.
    return SenseState(
        reading.sense,
        reading.event_count if confident else 0,
        floor,
        reading.mapping_confidence,
    )


def window_states(
    host_id: str,
    windows: Sequence[datetime],
    window_minutes: int,
    gap_windows: set[datetime],
    health: Sequence[tuple[datetime, str]],
    others: dict[datetime, list[SenseReading]],
    cfg: EcholocationConfig,
) -> list[WindowState]:
    step = timedelta(minutes=window_minutes)
    states = []
    for window in windows:
        reasons = []
        if window in gap_windows:
            reasons.append("EDR heartbeat gap")
        bad = unhealthy_state(health, window + step, cfg.healthy_sensor_states)
        if bad:
            reasons.append(f"SensorHealthState {bad}")
        senses = tuple(
            sense_state(r, cfg)
            for r in sorted(others.get(window, []), key=lambda r: r.sense)
            if r.sense in cfg.other_senses
        )
        states.append(
            WindowState(
                host_id=host_id,
                window=window,
                edr_reasons=tuple(reasons),
                senses=senses,
                active=tuple(s.sense for s in senses if s.active),
            )
        )
    return states


def episodes(states: Sequence[WindowState], window_minutes: int) -> list[Episode]:
    step = timedelta(minutes=window_minutes)
    out: list[Episode] = []
    current: Episode | None = None
    for state in states:
        if not state.edr_silent:
            current = None
            continue
        if current is None or state.window - current.windows[-1].window != step:
            current = Episode(state.host_id)
            out.append(current)
        current.windows.append(state)
    return out


def related_findings(
    prior: Iterable[Finding],
    host_id: str,
    start: datetime,
    end: datetime,
    cfg: EcholocationConfig,
) -> list[Finding]:
    """Tripwire / Scent findings on the host from ``lookback`` before ``start`` until ``end``."""
    lo = start - timedelta(minutes=cfg.tripwire_lookback_minutes)
    return sorted(
        (
            f
            for f in prior
            if f.host_id == host_id and f.module in RELATED_MODULES and lo <= f.first_seen < end
        ),
        key=lambda f: f.first_seen,
    )


def confidence(active: int, related: bool, cfg: EcholocationConfig) -> float:
    value = cfg.base_confidence + cfg.per_extra_sense * (active - 1)
    if related:
        value += cfg.tripwire_bonus
    return min(value, cfg.max_confidence)
