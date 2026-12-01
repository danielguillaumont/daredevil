"""The ``TelemetrySource`` protocol every engine reads through."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Protocol, runtime_checkable

from daredevil.models import Host, Sense, SenseReading, TelemetryEvent


@runtime_checkable
class TelemetrySource(Protocol):
    """Read-only access to hosts, per-window sense counts and notable raw events.

    Implementations: ``FixtureSource`` (offline JSONL) and ``LogAnalyticsSource`` (live).
    Windows with no events must be returned as zero-count readings: silence is the signal.
    """

    @property
    def name(self) -> str: ...

    @property
    def simulated(self) -> bool:
        """True when data is synthetic (fixtures or replay), never lab or production data."""
        ...

    @property
    def window_minutes(self) -> int: ...

    def time_range(self) -> tuple[datetime, datetime]:
        """Inclusive start and exclusive end of the data this source can answer for."""
        ...

    def hosts(self) -> list[Host]: ...

    def readings(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        senses: Iterable[Sense] | None = None,
        by_channel: bool = False,
    ) -> list[SenseReading]:
        """Per-window counts in ``[start, end)``.

        With ``by_channel=False`` there is one reading per host, sense and window
        (``channel is None``). With ``by_channel=True`` readings are split per event channel or
        provider, for senses that have channels (event log and Sysmon).
        """
        ...

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        """Raw events in ``[start, end)``, oldest first."""
        ...
