"""Radar state: what every sense on every host looked like, window by window.

``build_snapshot`` runs the detections over a source (fixture or live) and turns the per-window
readings into *frames*: for each window, each host gets a status and a ring of sense lights.

Lights, per host, sense and window (same baselines and thresholds as Heartbeat):

* ``green``: the sense is reporting at its normal rate.
* ``amber``: below its own baseline (``heartbeat.is_low``), not (yet) explained by a finding.
* ``red``: below baseline *and* named as silent by a finding already raised at that point.
* ``grey``: quiet and nothing expected, or the whole host is asleep / offline.

Host status: ``blinded`` once DD-001 has fired, ``alert`` once any other finding has, ``asleep``
when no sense is reporting (every light grey), else ``ok``. A finding counts from the moment it
could have been raised: its first window for event matches, ``min_windows`` later for the
baseline modules (Heartbeat, Echolocation), which need that many low windows.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict

from daredevil.config import Settings
from daredevil.correlate import correlate
from daredevil.detections.registry import Detection
from daredevil.detections.runner import run_detections
from daredevil.models import (
    SEVERITY_ORDER,
    Case,
    Finding,
    HostKind,
    Sense,
    SenseReading,
    Severity,
)
from daredevil.senses import heartbeat
from daredevil.sources.base import TelemetrySource

SENSES: tuple[Sense, ...] = ("edr", "eventlog", "sysmon", "network", "dns", "identity")
BLINDED_DETECTION = "DD-001"
BASELINE_MODULES = frozenset({"heartbeat", "echolocation"})

Light = Literal["green", "amber", "red", "grey"]
HostStatus = Literal["ok", "asleep", "alert", "blinded"]
STATUS_ORDER: dict[HostStatus, int] = {"ok": 0, "asleep": 1, "alert": 2, "blinded": 3}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class SenseCell(_Frozen):
    sense: Sense
    light: Light
    count: int
    expected: float | None = None


class HostFrame(_Frozen):
    host_id: str
    status: HostStatus
    cells: tuple[SenseCell, ...]


class Frame(_Frozen):
    t: datetime
    hosts: tuple[HostFrame, ...]


class Mark(_Frozen):
    """A finding on the timeline, at the moment it could have been raised."""

    t: datetime
    host_id: str
    detection_id: str
    title: str
    severity: Severity
    case_id: str | None
    finding_id: str


class RadarHost(_Frozen):
    host_id: str
    kind: HostKind
    fqdn: str | None
    ips: tuple[str, ...]
    status: HostStatus
    max_severity: Severity | None
    case_ids: tuple[str, ...]
    cells: tuple[SenseCell, ...]


class RadarSnapshot(_Frozen):
    source: str
    simulated: bool
    description: str
    start: datetime
    end: datetime
    window_minutes: int
    hosts: tuple[RadarHost, ...]
    frames: tuple[Frame, ...]
    marks: tuple[Mark, ...]
    findings: tuple[Finding, ...]
    cases: tuple[Case, ...]

    def case(self, case_id: str) -> Case | None:
        return next((c for c in self.cases if c.case_id == case_id), None)


def raised_at(finding: Finding, step: timedelta, min_windows: int) -> datetime:
    """When a finding could first have been raised (see module docstring)."""
    if finding.module in BASELINE_MODULES:
        return finding.first_seen + step * min_windows
    return finding.first_seen


def _silenced(findings: Sequence[Finding]) -> set[str]:
    """Senses findings name as silent (``eventlog:Channel`` counts for the channel only)."""
    return {s for f in findings for s in f.senses_silent if ":" not in s}


def host_frame(
    host_id: str,
    readings: dict[str, SenseReading],
    visible: Sequence[Finding],
    settings: Settings,
) -> HostFrame:
    """One host in one window: sense lights from the annotated readings, status from findings."""
    silenced = _silenced(visible)
    cells: list[SenseCell] = []
    reporting = False
    for sense in SENSES:
        reading = readings.get(sense)
        count = reading.event_count if reading else 0
        expected = reading.baseline_p50 if reading else None
        low = heartbeat.is_low(reading, settings.heartbeat) if reading else False
        light: Light
        if low:
            light = "red" if sense in silenced else "amber"
        elif count == 0:
            light = "grey"
        else:
            light = "green"
            reporting = True
        cells.append(SenseCell(sense=sense, light=light, count=count, expected=expected))
    status: HostStatus
    if any(f.detection_id == BLINDED_DETECTION for f in visible):
        status = "blinded"
    elif visible:
        status = "alert"
    elif not reporting:
        status = "asleep"
        cells = [c.model_copy(update={"light": "grey"}) for c in cells]
    else:
        status = "ok"
    return HostFrame(host_id=host_id, status=status, cells=tuple(cells))


def build_snapshot(
    source: TelemetrySource,
    settings: Settings,
    detections: Sequence[Detection],
    start: datetime,
    end: datetime,
    *,
    description: str = "",
) -> RadarSnapshot:
    result = run_detections(source, settings, detections, start, end)
    cases = correlate(result.findings, timedelta(minutes=settings.correlation.case_window_minutes))
    case_of = {f.finding_id: c.case_id for c in cases for f in c.findings}
    step = timedelta(minutes=source.window_minutes)
    min_windows = settings.heartbeat.min_windows

    history = source.readings(
        start - timedelta(days=settings.heartbeat.baseline_days), end, senses=SENSES
    )
    annotated = heartbeat.annotate(history, start, end, settings.heartbeat)
    by_window: dict[tuple[str, datetime], dict[str, SenseReading]] = {}
    for rows in annotated.values():
        for r in rows:
            by_window.setdefault((r.host_id, r.window_start), {})[r.sense] = r

    hosts = sorted(source.hosts(), key=lambda h: h.host_id)
    raised = {f.finding_id: raised_at(f, step, min_windows) for f in result.findings}
    frames: list[Frame] = []
    t = start
    while t < end:
        frame_hosts = []
        for host in hosts:
            visible = [
                f
                for f in result.findings
                if f.host_id == host.host_id and raised[f.finding_id] < t + step
            ]
            frame_hosts.append(
                host_frame(host.host_id, by_window.get((host.host_id, t), {}), visible, settings)
            )
        frames.append(Frame(t=t, hosts=tuple(frame_hosts)))
        t += step

    last = {h.host_id: h for h in frames[-1].hosts} if frames else {}
    radar_hosts = []
    for host in hosts:
        own = [f for f in result.findings if f.host_id == host.host_id]
        final = last.get(host.host_id)
        radar_hosts.append(
            RadarHost(
                host_id=host.host_id,
                kind=host.kind,
                fqdn=host.fqdn,
                ips=host.ips,
                status=final.status if final else "ok",
                max_severity=max(
                    (f.severity for f in own), key=SEVERITY_ORDER.__getitem__, default=None
                ),
                case_ids=tuple(c.case_id for c in cases if c.host_id == host.host_id),
                cells=final.cells if final else (),
            )
        )
    marks = sorted(
        (
            Mark(
                t=min(raised[f.finding_id], end),
                host_id=f.host_id,
                detection_id=f.detection_id,
                title=f.title,
                severity=f.severity,
                case_id=case_of.get(f.finding_id),
                finding_id=f.finding_id,
            )
            for f in result.findings
        ),
        key=lambda m: (m.t, m.host_id, m.detection_id),
    )
    return RadarSnapshot(
        source=result.source,
        simulated=result.simulated,
        description=description,
        start=start,
        end=end,
        window_minutes=source.window_minutes,
        hosts=tuple(radar_hosts),
        frames=tuple(frames),
        marks=tuple(marks),
        findings=tuple(result.findings),
        cases=tuple(cases),
    )
