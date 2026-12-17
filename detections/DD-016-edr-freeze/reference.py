"""DD-016 Security process frozen through WerFaultSecure (EDR-Freeze): reference for the KQL.

Signal: a process start of ``WerFaultSecure.exe`` whose command line names a target process
(``/pid``) and an encryption handle (``/encfile``), and whose parent is not one of
``blinding.werfault_parents`` (the Windows Error Reporting processes that start it for real
crashes).

Confidence 0.85. 0.95 when the parent runs from outside ``C:\\Windows\\``: a tool in a user or
temp folder driving the crash dumper is how EDR-Freeze is used.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses.process import PROCESS_TABLES, ProcessStart, process_starts
from daredevil.senses.tripwire import bursts, event_evidence

IMAGE = "werfaultsecure.exe"


def is_freeze(start: ProcessStart, wer_parents: set[str]) -> bool:
    """True for WerFaultSecure aimed at a process by something outside Error Reporting."""
    cmd = start.command_line.lower()
    return (
        start.name == IMAGE
        and "/pid" in cmd
        and "/encfile" in cmd
        and start.parent_name not in wer_parents
    )


def detect(ctx: DetectionContext) -> list[Finding]:
    parents = {p.lower() for p in ctx.settings.blinding.werfault_parents}
    rows = ctx.source.events(ctx.start, ctx.end, tables=list(PROCESS_TABLES))
    hits = [p for p in process_starts(rows) if is_freeze(p, parents)]
    by_event = {id(p.event): p for p in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((p.event for p in hits), gap):
        starts = [by_event[id(e)] for e in burst]
        outside = any(
            s.parent_path and not s.parent_path.lower().startswith("c:\\windows\\") for s in starts
        )
        parents_seen = sorted({s.parent_name or "unknown parent" for s in starts})
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.95 if outside else 0.85,
                summary=f"{', '.join(parents_seen)} started WerFaultSecure.exe against a "
                "process with /pid and /encfile (EDR-Freeze pattern: the target is dumped, "
                "then left suspended)",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
