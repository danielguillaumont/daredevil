"""DD-009 Event log cleared: Python reference for sentinel.kql.

* Security 1102: "The audit log was cleared" (only the Security log logs this).
* System 104 from Microsoft-Windows-Eventlog: any other log was cleared; EventData names it.

Security 1105 (automatic backup when the log is full) is retention working, not clearing.
Clears on one host within ``tripwire.burst_minutes`` become one finding.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field


def cleared_log(event: TelemetryEvent) -> str | None:
    """Name of the log this event says was cleared, else None."""
    if event.table == "SecurityEvent" and event.event_id == 1102:
        return "Security"
    if event.table == "Event" and event.event_id == 104 and event.channel == "System":
        return field(event, "Channel", default="unknown")
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    events = ctx.source.events(
        ctx.start, ctx.end, tables=["SecurityEvent", "Event"], event_ids=[1102, 104]
    )
    clears = [e for e in events if cleared_log(e) is not None]
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)

    findings = []
    for burst in bursts(clears, gap):
        logs = sorted({cleared_log(e) or "" for e in burst})
        actors = sorted({field(e, "SubjectUserName") for e in burst} - {""})
        by = f" by {', '.join(actors)}" if actors else ""
        security = "Security" in logs
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.95 if security else 0.9,
                summary=f"{', '.join(logs)} log{'s' if len(logs) > 1 else ''} cleared{by}",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
