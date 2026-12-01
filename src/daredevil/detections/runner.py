"""Run detection reference implementations over a telemetry source."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import structlog

from daredevil.config import Settings
from daredevil.detections.context import DetectionContext
from daredevil.detections.registry import Detection
from daredevil.models import SEVERITY_ORDER, Finding
from daredevil.sources.base import TelemetrySource

log = structlog.get_logger(__name__)

# Event-match modules run first so Heartbeat and Echolocation can use their findings.
MODULE_ORDER = {"tripwire": 0, "scent": 1, "heartbeat": 2, "echolocation": 3}


@dataclass
class HuntResult:
    source: str
    simulated: bool
    start: datetime
    end: datetime
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Finding] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    detections_run: list[str] = field(default_factory=list)


def hunt_window(
    source: TelemetrySource, since: timedelta, now: datetime | None = None
) -> tuple[datetime, datetime]:
    """The window to hunt in: ``since`` back from the end of the source's data (or ``now``)."""
    end = now if now is not None else source.time_range()[1]
    return end - since, end


def _suppressed(finding: Finding, settings: Settings, ignored_hosts: set[str]) -> bool:
    if finding.host_id in ignored_hosts:
        return True
    return any(
        w.host_id in ("*", finding.host_id) and w.start <= finding.first_seen < w.end
        for w in settings.maintenance_windows
    )


def run_detections(
    source: TelemetrySource,
    settings: Settings,
    detections: Sequence[Detection],
    start: datetime,
    end: datetime,
    *,
    host_id: str | None = None,
    raise_errors: bool = False,
) -> HuntResult:
    """Run every detection in module order and collect findings inside ``[start, end)``."""
    result = HuntResult(source=source.name, simulated=source.simulated, start=start, end=end)
    ignored = {h.host_id for h in source.hosts() if settings.ignore_tag in h.tags}
    ordered = sorted(detections, key=lambda d: (MODULE_ORDER[d.modules[-1]], d.id))
    prior: list[Finding] = []
    for detection in ordered:
        ctx = DetectionContext(
            detection=detection,
            source=source,
            settings=settings,
            start=start,
            end=end,
            prior=tuple(prior),
        )
        try:
            produced = detection.load_reference()(ctx)
        except Exception as exc:
            if raise_errors:
                raise
            log.error("detection_failed", detection=detection.id, error=str(exc))
            result.errors[detection.id] = f"{type(exc).__name__}: {exc}"
            continue
        result.detections_run.append(detection.id)
        for finding in produced:
            if not start <= finding.first_seen < end:
                continue
            if host_id is not None and finding.host_id != host_id:
                continue
            if _suppressed(finding, settings, ignored):
                result.suppressed.append(finding)
                continue
            prior.append(finding)
            result.findings.append(finding)
    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.first_seen, f.host_id, f.detection_id)
    )
    return result
