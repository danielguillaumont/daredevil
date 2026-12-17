"""DD-024 Defender security intelligence updates frozen: reference for the KQL.

An agent that cannot update still looks healthy, and slowly goes blind to new malware.
Anthropic's September 2026 threat report describes an operator who froze security updates
before acting. Signals:

* ``MpCmdRun`` with ``-RemoveDefinitions`` (rolls back or wipes the intelligence): 0.9;
* Defender 5007 whose ``New Value`` turns on a ``Disable*`` setting under
  ``Signature Updates`` (for example ``SignatureDisableUpdateOnStartupWithoutEngine``): 0.8.
  Other update settings (the interval, the source order) change for ordinary reasons and are
  left alone (VERIFY-IN-LAB which settings Defender reports here);
* at least ``blinding.update_failures_min`` Defender 2001 events (update failed) on the host
  in the window: 0.6, medium.
"""

from __future__ import annotations

import re
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.process import as_process_start
from daredevil.senses.tripwire import bursts, event_evidence, field

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
DISABLE = re.compile(r"\\signature updates\\\w*disable\w*\s*=\s*0x0*1\b", re.IGNORECASE)


def freeze(event: TelemetryEvent) -> str | None:
    start = as_process_start(event)
    if start is not None:
        cmd = start.command_line.lower()
        ok = ("mpcmdrun" in start.name or "mpcmdrun" in cmd) and "-removedefinitions" in cmd
        return "removed" if ok else None
    if event.table == "Event" and event.channel == DEFENDER:
        if event.event_id == 5007:
            new = field(event, "New Value", "NewValue")
            return "settings" if DISABLE.search(new) else None
        if event.event_id == 2001:
            return "failed"
    return None


LABEL = {
    "removed": "security intelligence removed (MpCmdRun -RemoveDefinitions)",
    "settings": "an update setting disabled (5007)",
    "failed": "repeated update failures (2001)",
}


def detect(ctx: DetectionContext) -> list[Finding]:
    tables = ["DeviceProcessEvents", "Event", "SecurityEvent"]
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [(e, s) for e in events if (s := freeze(e)) is not None]
    labels = {id(e): s for e, s in hits}
    failures: dict[str, int] = {}
    for e, s in hits:
        if s == "failed":
            failures[e.host_id] = failures.get(e.host_id, 0) + 1
    minimum = ctx.settings.blinding.update_failures_min
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    strong = [(e, s) for e, s in hits if s != "failed"]
    for burst in bursts((e for e, _ in strong), gap):
        kinds = {labels[id(e)] for e in burst}
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.9 if "removed" in kinds else 0.8,
                summary="Defender updates frozen: " + "; ".join(LABEL[k] for k in sorted(kinds)),
                evidence=[event_evidence(e) for e in burst],
            )
        )
    strong_hosts = {f.host_id for f in findings}
    for host, count in sorted(failures.items()):
        if count < minimum or host in strong_hosts:
            continue
        failed = [e for e, s in hits if s == "failed" and e.host_id == host]
        findings.append(
            ctx.finding(
                host_id=host,
                first_seen=failed[0].time,
                last_seen=failed[-1].time,
                confidence=0.6,
                severity="medium",
                summary=f"Defender security intelligence update failed {count} times",
                evidence=[event_evidence(e) for e in failed[:5]],
            )
        )
    return findings
