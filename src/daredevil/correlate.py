"""Group findings into Cases (BUILD_PLAN §6.4).

Findings on one host form one Case while each next finding starts within
``correlation.case_window_minutes`` of the latest activity already in the Case. A Case takes
the highest severity, the union of ATT&CK IDs and families, and an ordered timeline: one entry
per finding plus one per piece of event evidence. Pure functions only; Verdict and the Radar
work on Cases.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from daredevil.models import SEVERITY_ORDER, Case, Finding, Severity, TimelineEntry

MAX_EVIDENCE_PER_FINDING = 5


def case_id(host_id: str, findings: Iterable[Finding]) -> str:
    """Stable ID from the host and the earliest finding."""
    first = min(findings, key=lambda f: (f.first_seen, f.detection_id))
    key = f"{host_id}|{first.finding_id}"
    return "C-" + hashlib.sha256(key.encode()).hexdigest()[:12]


def _evidence_entry(finding: Finding, item: dict[str, Any]) -> TimelineEntry | None:
    raw_time = item.get("time")
    if not isinstance(raw_time, str):
        return None
    try:
        time = datetime.fromisoformat(raw_time)
    except ValueError:
        return None
    where = str(item.get("channel") or item.get("table") or "event")
    event_id = item.get("event_id")
    label = f"{where} {event_id}" if event_id is not None else where
    replay = " (replay)" if item.get("replay") else ""
    return TimelineEntry(
        time=time,
        source=label,
        description=f"evidence for {finding.detection_id}{replay}",
        finding_id=finding.finding_id,
    )


def timeline(findings: Iterable[Finding]) -> tuple[TimelineEntry, ...]:
    entries: list[TimelineEntry] = []
    for f in findings:
        entries.append(
            TimelineEntry(
                time=f.first_seen,
                source=f"{f.detection_id} ({f.module})",
                description=f"{f.title}: {f.summary}" if f.summary else f.title,
                finding_id=f.finding_id,
            )
        )
        for item in f.evidence[:MAX_EVIDENCE_PER_FINDING]:
            entry = _evidence_entry(f, item)
            if entry is not None:
                entries.append(entry)
    # Findings sort before their own evidence at the same instant.
    return tuple(sorted(entries, key=lambda e: (e.time, e.description.startswith("evidence"))))


def build_case(findings: list[Finding]) -> Case:
    ordered = sorted(findings, key=lambda f: (f.first_seen, f.detection_id))
    severity: Severity = max((f.severity for f in ordered), key=lambda s: SEVERITY_ORDER[s])
    families = tuple(dict.fromkeys(f.family for f in ordered))
    return Case(
        case_id=case_id(ordered[0].host_id, ordered),
        host_id=ordered[0].host_id,
        severity=severity,
        attack=tuple(sorted({a for f in ordered for a in f.attack})),
        families=families,
        first_seen=ordered[0].first_seen,
        last_seen=max(f.last_seen for f in ordered),
        findings=tuple(ordered),
        timeline=timeline(ordered),
    )


def correlate(findings: Iterable[Finding], window: timedelta) -> list[Case]:
    """Cases, most severe first, then oldest first."""
    by_host: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_host[f.host_id].append(f)

    cases: list[Case] = []
    for host_findings in by_host.values():
        host_findings.sort(key=lambda f: (f.first_seen, f.detection_id))
        group: list[Finding] = []
        latest: datetime | None = None
        for f in host_findings:
            if latest is not None and f.first_seen - latest > window:
                cases.append(build_case(group))
                group = []
                latest = None
            group.append(f)
            latest = f.last_seen if latest is None else max(latest, f.last_seen)
        if group:
            cases.append(build_case(group))
    return sorted(cases, key=lambda c: (-SEVERITY_ORDER[c.severity], c.first_seen, c.host_id))
