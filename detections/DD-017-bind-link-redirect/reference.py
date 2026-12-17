"""DD-017 Bind link API loaded by a non-system process: reference for the KQL.

Signal: an image load of one of ``blinding.bindlink_dlls`` (``bindfltapi.dll``,
``bindlink.dll``) into a process whose image is not under ``blinding.bindlink_allowed_dirs``
(System32 and SysWOW64 by default).

Confidence 0.85; 0.9 when the process runs from a user-writable place (``\\users\\``,
``\\programdata\\``, ``\\temp\\``). Sysmon 7 does not say who signed the *loading* process, so
the folder stands in for "not a Windows component" (see To verify in the README).
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses.process import IMAGE_LOAD_TABLES, ImageLoad, image_loads
from daredevil.senses.tripwire import bursts, event_evidence

USER_WRITABLE = ("\\users\\", "\\programdata\\", "\\temp\\", "\\appdata\\")


def is_suspicious(load: ImageLoad, dlls: set[str], allowed: tuple[str, ...]) -> bool:
    if load.module not in dlls:
        return False
    path = load.process_path.lower()
    return not path.startswith(allowed)


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.blinding
    dlls = {d.lower() for d in cfg.bindlink_dlls}
    allowed = tuple(d.lower() for d in cfg.bindlink_allowed_dirs)
    rows = ctx.source.events(ctx.start, ctx.end, tables=list(IMAGE_LOAD_TABLES))
    hits = [i for i in image_loads(rows) if is_suspicious(i, dlls, allowed)]
    by_event = {id(i.event): i for i in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((i.event for i in hits), gap):
        loads = [by_event[id(e)] for e in burst]
        writable = any(any(w in i.process_path.lower() for w in USER_WRITABLE) for i in loads)
        procs = sorted({i.process_path or i.process_name for i in loads})
        modules = sorted({i.module for i in loads})
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.9 if writable else 0.85,
                summary=f"{', '.join(procs)} loaded the bind link API ({', '.join(modules)}); "
                "bind links can redirect a security product's folders (EDR-Redir pattern)",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
