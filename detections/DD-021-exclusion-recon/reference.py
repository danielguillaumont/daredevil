"""DD-021 Defender exclusions or configuration enumerated: reference for the KQL.

Process starts whose command line reads Defender's exclusions:

* ``MpCmdRun`` with ``-CheckExclusion`` (works without admin rights; 0.85);
* ``reg query`` of ``Windows Defender\\Exclusions`` (0.8);
* ``Get-MpPreference`` selecting ``Exclusion*`` properties (0.7).

Medium severity: discovery, not blinding. Its value is as context; an intruder who lists the
exclusions is about to drop a payload into one.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses.process import PROCESS_TABLES, ProcessStart, process_starts
from daredevil.senses.tripwire import bursts, event_evidence


def recon(start: ProcessStart) -> tuple[str, float] | None:
    cmd = start.command_line.lower()
    if "mpcmdrun" in (start.name + cmd) and "-checkexclusion" in cmd:
        return "MpCmdRun -CheckExclusion", 0.85
    if "reg" in start.name and " query" in cmd and "windows defender\\exclusions" in cmd:
        return "reg query Windows Defender\\Exclusions", 0.8
    if "get-mppreference" in cmd and "exclusion" in cmd:
        return "Get-MpPreference Exclusion*", 0.7
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    rows = ctx.source.events(ctx.start, ctx.end, tables=list(PROCESS_TABLES))
    hits = [(p, r) for p in process_starts(rows) if (r := recon(p)) is not None]
    labels = {id(p.event): r for p, r in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((p.event for p, _ in hits), gap):
        what = [labels[id(e)] for e in burst]
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=max(c for _, c in what),
                summary="Defender exclusions enumerated: "
                + ", ".join(sorted({w for w, _ in what})),
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
