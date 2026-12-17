"""Incidents and alerts: the pure part of `watch`.

An **incident** is one host's blinding episode. Every finding on a host joins that host's
open incident if it starts within ``correlation.case_window_minutes`` of the incident's last
activity; otherwise it opens a new one. So DD-003 (WFP filter), DD-002 (EDR gap) and DD-001
(blinded host) on the same host in the same hour are one incident and one alert.

Alerts are raised on four transitions only:

* ``opened``: a new incident.
* ``escalated``: the incident's severity rose, because a more severe finding joined or because
  it has lasted past a step in ``watch.escalate_after_minutes`` (one level per step).
* ``resolved``: nothing new for ``watch.resolve_after_minutes``: no new finding joined and
  no ongoing one (a gap whose end keeps moving) grew.
* ``heartbeat``: watch itself is alive (raised by the loop, not here).

A finding already recorded in an incident never opens another: findings are identified by
``Finding.finding_id`` (detection, host, start), so the same hit seen on the next run is the
same hit.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from daredevil.models import SEVERITY_ORDER, Finding, Severity

AlertKind = Literal["opened", "escalated", "resolved", "heartbeat"]
LEVELS: tuple[Severity, ...] = ("low", "medium", "high", "critical")


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    host_id: str
    status: Literal["open", "resolved"] = "open"
    opened_at: datetime = Field(description="Watch clock time it was opened.")
    first_seen: datetime = Field(description="Earliest finding start.")
    last_seen: datetime = Field(description="Latest finding end.")
    last_observed: datetime = Field(description="Watch clock time a finding last joined.")
    resolved_at: datetime | None = None
    base_severity: Severity
    severity: Severity
    escalation_steps: int = 0
    confidence: float = 0.0
    detections: list[str] = Field(default_factory=list)
    families: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    summary: str = ""

    @property
    def duration(self) -> timedelta:
        return self.last_seen - self.first_seen


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: AlertKind
    time: datetime
    incident_id: str | None = None
    host_id: str | None = None
    severity: Severity = "low"
    previous_severity: Severity | None = None
    title: str
    summary: str = ""
    detections: list[str] = Field(default_factory=list)
    attack: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    simulated: bool = False

    @property
    def alert_id(self) -> str:
        return f"{self.incident_id or 'watch'}:{self.kind}:{self.time.isoformat()}"


def raise_level(severity: Severity, steps: int) -> Severity:
    return LEVELS[min(LEVELS.index(severity) + steps, len(LEVELS) - 1)]


def _max(a: Severity, b: Severity) -> Severity:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


def incident_id(host_id: str, first_seen: datetime) -> str:
    return f"INC-{host_id}-{first_seen.strftime('%Y%m%dT%H%M')}"


def _absorb(incident: Incident, finding: Finding, now: datetime) -> None:
    new_hit = finding.finding_id not in incident.finding_ids
    if new_hit or finding.last_seen > incident.last_seen:
        # Activity: a new hit, or an old one that is still going (a gap that keeps growing).
        # The same finished hit seen again on the next run is not activity.
        incident.last_observed = now
    incident.first_seen = min(incident.first_seen, finding.first_seen)
    incident.last_seen = max(incident.last_seen, finding.last_seen)
    incident.base_severity = _max(incident.base_severity, finding.severity)
    incident.confidence = max(incident.confidence, finding.confidence)
    for values, new in (
        (incident.detections, [finding.detection_id]),
        (incident.families, [finding.family]),
        (incident.attack, list(finding.attack)),
    ):
        values.extend(v for v in new if v not in values)
        values.sort()
    if finding.finding_id not in incident.finding_ids:
        incident.finding_ids.append(finding.finding_id)
    # The most severe, most confident finding speaks for the incident.
    if SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[incident.base_severity]:
        incident.summary = f"{finding.detection_id} {finding.title}: {finding.summary}"


def _steps(incident: Incident, escalate_after: Sequence[int]) -> int:
    minutes = incident.duration.total_seconds() / 60
    return sum(1 for step in escalate_after if minutes >= step)


def _alert(kind: AlertKind, incident: Incident, now: datetime, simulated: bool) -> Alert:
    titles = {
        "opened": "Daredevil incident opened",
        "escalated": "Daredevil incident escalated",
        "resolved": "Daredevil incident resolved",
        "heartbeat": "Daredevil watch heartbeat",
    }
    return Alert(
        kind=kind,
        time=now,
        incident_id=incident.incident_id,
        host_id=incident.host_id,
        severity=incident.severity,
        title=f"{titles[kind]}: {incident.host_id}",
        summary=incident.summary,
        detections=list(incident.detections),
        attack=list(incident.attack),
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        simulated=simulated,
    )


def reconcile(
    incidents: Iterable[Incident],
    findings: Sequence[Finding],
    now: datetime,
    *,
    join_minutes: int,
    resolve_after_minutes: int,
    escalate_after_minutes: Sequence[int],
    simulated: bool = False,
) -> tuple[list[Incident], list[Alert]]:
    """Fold one run's findings into the incidents. Returns (changed incidents, alerts)."""
    known = list(incidents)
    seen_ids = {fid for inc in known for fid in inc.finding_ids}
    open_by_host: dict[str, Incident] = {}
    for inc in known:
        if inc.status == "open":
            open_by_host[inc.host_id] = inc
    before = {inc.incident_id: inc.severity for inc in open_by_host.values()}
    opened: list[Incident] = []
    changed: dict[str, Incident] = {}
    join = timedelta(minutes=join_minutes)

    for finding in sorted(findings, key=lambda f: (f.first_seen, f.detection_id)):
        current = open_by_host.get(finding.host_id)
        if finding.finding_id in seen_ids:
            # The same hit again: it keeps its incident alive but opens nothing.
            if current is not None and finding.finding_id in current.finding_ids:
                _absorb(current, finding, now)
                changed[current.incident_id] = current
            continue
        if current is None or finding.first_seen > current.last_seen + join:
            current = Incident(
                incident_id=incident_id(finding.host_id, finding.first_seen),
                host_id=finding.host_id,
                opened_at=now,
                first_seen=finding.first_seen,
                last_seen=finding.last_seen,
                last_observed=now,
                base_severity=finding.severity,
                severity=finding.severity,
            )
            if finding.host_id in open_by_host:  # a new episode replaces the old one
                old = open_by_host[finding.host_id]
                old.status, old.resolved_at = "resolved", now
                changed[old.incident_id] = old
            open_by_host[finding.host_id] = current
            opened.append(current)
        _absorb(current, finding, now)
        seen_ids.add(finding.finding_id)
        changed[current.incident_id] = current

    alerts: list[Alert] = []
    resolve = timedelta(minutes=resolve_after_minutes)
    for inc in list(open_by_host.values()):
        steps = _steps(inc, escalate_after_minutes)
        inc.escalation_steps = max(inc.escalation_steps, steps)
        inc.severity = raise_level(inc.base_severity, inc.escalation_steps)
        if inc in opened:
            alerts.append(_alert("opened", inc, now, simulated))
        elif SEVERITY_ORDER[inc.severity] > SEVERITY_ORDER[before.get(inc.incident_id, "low")]:
            alert = _alert("escalated", inc, now, simulated)
            alert.previous_severity = before[inc.incident_id]
            alerts.append(alert)
            changed[inc.incident_id] = inc
        if now - inc.last_observed >= resolve:
            inc.status, inc.resolved_at = "resolved", now
            alerts.append(_alert("resolved", inc, now, simulated))
            changed[inc.incident_id] = inc
    for old in changed.values():
        if old.status == "resolved" and old.resolved_at == now and old not in open_by_host.values():
            alerts.append(_alert("resolved", old, now, simulated))
    return list(changed.values()), alerts
