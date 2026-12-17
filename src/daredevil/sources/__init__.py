"""Telemetry sources: offline fixtures and live Log Analytics."""

from __future__ import annotations

from pathlib import Path

from daredevil.config import Settings, resolve_path
from daredevil.sources.base import TelemetrySource
from daredevil.sources.fixture import FixtureSource
from daredevil.sources.loganalytics import LogAnalyticsSource
from daredevil.sources.ndjson import NdjsonSource, is_ndjson_export

__all__ = ["FixtureSource", "LogAnalyticsSource", "NdjsonSource", "TelemetrySource", "open_source"]


def open_source(settings: Settings, offline: Path | None = None) -> TelemetrySource:
    """Pick the source: an explicit fixture dir or NDJSON export, else live if configured."""
    if offline is not None and is_ndjson_export(offline):
        return NdjsonSource(offline, settings.ndjson, hostmap=settings.hostmap)
    if offline is not None:
        return FixtureSource(offline, hostmap=settings.hostmap)
    if settings.live.workspace_id:
        source = LogAnalyticsSource(
            settings.live.workspace_id,
            window_minutes=settings.heartbeat.window_minutes,
            timespan_hours=settings.live.timespan_hours,
            timeout_s=settings.live.query_timeout_s,
            hostmap=settings.hostmap,
        )
        if settings.mde_api.enabled:
            from daredevil.sources.mdeapi import MachineActions

            source.use_machine_actions(MachineActions(settings.mde_api))
        if settings.audit.log_queries:
            source.audit_queries(resolve_path(settings.audit.query_log, "audit/queries.jsonl"))
        return source
    raise ValueError(
        "no telemetry source: pass --offline FIXTURE_DIR or set DAREDEVIL_WORKSPACE_ID"
    )
