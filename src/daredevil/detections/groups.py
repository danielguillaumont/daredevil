"""Host groups: run detections with each group's own thresholds.

A group overrides only detection-tuning sections (``GROUP_SECTIONS``). Hosts are assigned to
the first group that matches them, and to no group otherwise. Each group with hosts gets its
own pass of every detection with its merged settings; a pass keeps only the findings for its
own hosts. One pass per group is simple and keeps engines unaware of groups: a detection
always reads one ``Settings``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from fnmatch import fnmatchcase

from daredevil.config import HostGroup, Settings
from daredevil.detections.registry import Detection
from daredevil.detections.runner import HuntResult, run_detections
from daredevil.models import SEVERITY_ORDER, Host
from daredevil.sources.base import TelemetrySource

DEFAULT_GROUP = "default"


def group_of(host: Host, groups: Sequence[HostGroup]) -> str:
    """The name of the first group matching ``host``, else ``default``."""
    for group in groups:
        m = group.match
        if (
            any(fnmatchcase(host.host_id.upper(), pattern.upper()) for pattern in m.hosts)
            or host.kind in m.kinds
            or any(tag in host.tags for tag in m.tags)
        ):
            return group.name
    return DEFAULT_GROUP


def group_settings(settings: Settings, group: HostGroup) -> Settings:
    """``settings`` with the group's section overrides merged in, re-validated."""
    data = settings.model_dump()
    for section, values in group.overrides.items():
        data[section] = {**data[section], **values}
    return Settings.model_validate(data)


def assignments(source: TelemetrySource, settings: Settings) -> dict[str, str]:
    """Host ID -> group name, for every host the source knows."""
    return {h.host_id: group_of(h, settings.host_groups) for h in source.hosts()}


def run_grouped(
    source: TelemetrySource,
    settings: Settings,
    detections: Sequence[Detection],
    start: datetime,
    end: datetime,
    *,
    host_id: str | None = None,
) -> HuntResult:
    """``run_detections``, once per host group with that group's thresholds."""
    if not settings.host_groups:
        return run_detections(source, settings, detections, start, end, host_id=host_id)
    groups = {g.name: g for g in settings.host_groups}
    owner = assignments(source, settings)
    merged = HuntResult(source=source.name, simulated=source.simulated, start=start, end=end)
    passes = [DEFAULT_GROUP, *(g for g in groups if g in owner.values())]
    for name in passes:
        tuned = group_settings(settings, groups[name]) if name in groups else settings
        result = run_detections(source, tuned, detections, start, end, host_id=host_id)

        def mine(finding_host: str, group: str = name) -> bool:
            return owner.get(finding_host, DEFAULT_GROUP) == group

        merged.findings += [f for f in result.findings if mine(f.host_id)]
        merged.suppressed += [f for f in result.suppressed if mine(f.host_id)]
        for detection_id, error in result.errors.items():
            merged.errors[detection_id if name == DEFAULT_GROUP else f"{detection_id}@{name}"] = (
                error
            )
        if name == DEFAULT_GROUP:
            merged.detections_run = result.detections_run
            merged.expired_suppressions = result.expired_suppressions
    merged.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.first_seen, f.host_id, f.detection_id)
    )
    return merged
