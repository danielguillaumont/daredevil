"""A read-only ``TelemetrySource`` over the events of one recording."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from daredevil.models import Host, Sense, SenseReading, TelemetryEvent


class RecordedSource:
    """Events from a public recording. Not synthetic, and not our lab: its own evidence tier.

    Recordings are minutes long, so there are no per-window readings: Heartbeat and
    Echolocation need a baseline a recording cannot give, and stay quiet. Tripwire and Scent
    match events and run as they would live.
    """

    def __init__(self, name: str, events: Sequence[TelemetryEvent], window_minutes: int = 15):
        self._name = name
        self._events = sorted(events, key=lambda e: (e.time, e.host_id))
        self._window = window_minutes

    @property
    def name(self) -> str:
        return f"recorded:{self._name}"

    @property
    def simulated(self) -> bool:
        return False

    @property
    def window_minutes(self) -> int:
        return self._window

    def time_range(self) -> tuple[datetime, datetime]:
        if not self._events:
            raise ValueError(f"recording {self._name} has no usable events")
        step = timedelta(minutes=self._window)
        first = self._events[0].time
        minute = first.minute - first.minute % self._window
        start = first.replace(minute=minute, second=0, microsecond=0)
        return start, self._events[-1].time + step

    def hosts(self) -> list[Host]:
        return [Host(host_id=h) for h in sorted({e.host_id for e in self._events})]

    def readings(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        senses: Iterable[Sense] | None = None,
        by_channel: bool = False,
    ) -> list[SenseReading]:
        return []

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        wanted = set(tables) if tables is not None else None
        ids = set(event_ids) if event_ids is not None else None
        return [
            e for e in self._events
            if start <= e.time < end
            and (host_id is None or e.host_id == host_id)
            and (wanted is None or e.table in wanted)
            and (ids is None or e.event_id in ids)
        ]  # fmt: skip
