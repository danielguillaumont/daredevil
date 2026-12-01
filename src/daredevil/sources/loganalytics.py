"""Live telemetry from a Log Analytics workspace (Microsoft Sentinel).

LIVE-PENDING: the query implementation lands in Phase 1. Until then this class exists so the
CLI and configuration can select it, and so callers depend on the protocol, not the fixture.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from daredevil.models import Host, Sense, SenseReading, TelemetryEvent

_PENDING = "LIVE-PENDING: live Log Analytics queries land in Phase 1"


class LogAnalyticsSource:
    """``TelemetrySource`` backed by ``azure-monitor-query`` (stub)."""

    def __init__(self, workspace_id: str, window_minutes: int = 15) -> None:
        if not workspace_id:
            raise ValueError("workspace_id is required for live mode")
        self.workspace_id = workspace_id
        self._window_minutes = window_minutes

    @property
    def name(self) -> str:
        return "loganalytics"

    @property
    def simulated(self) -> bool:
        return False

    @property
    def window_minutes(self) -> int:
        return self._window_minutes

    def time_range(self) -> tuple[datetime, datetime]:
        raise NotImplementedError(_PENDING)

    def hosts(self) -> list[Host]:
        raise NotImplementedError(_PENDING)

    def readings(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        senses: Iterable[Sense] | None = None,
        by_channel: bool = False,
    ) -> list[SenseReading]:
        raise NotImplementedError(_PENDING)

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        raise NotImplementedError(_PENDING)
