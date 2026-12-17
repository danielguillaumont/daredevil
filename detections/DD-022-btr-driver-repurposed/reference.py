"""DD-022 Defender boot-time remediation driver repurposed: reference for the KQL.

Defender's boot-time removal driver (``BTR.sys``) deletes files listed in a ``:changelist``
alternate data stream at the next boot. Check Point (2026) showed that an administrator can
write that list themselves and have Microsoft's own signed driver delete a security product
before it starts. Signals (after Elastic's "Potential Evasion via Boot Time Removal Tool"):

* a file stream whose name ends ``:changelist`` created by a process other than PID 4 and
  the Microsoft removal tools (``MRT.exe`` in System32, ``MsMpEng.exe`` in a Windows
  Defender folder): Sysmon 15 or ``DeviceFileEvents``
  (0.9);
* a service's ``Args`` registry value set to data ending ``:changelist``: Sysmon 13 or
  ``DeviceRegistryEvents`` (0.85);
* both in one burst: 0.95.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.process import basename
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSMON = "Microsoft-Windows-Sysmon/Operational"
# Removal tools count only from their own folders: a copy named MsMpEng.exe elsewhere does not.
REMOVAL_TOOLS = {"mrt.exe": "\\windows\\system32\\", "msmpeng.exe": "\\windows defender\\"}
STREAM = ":changelist"


def is_removal_tool(path: str) -> bool:
    folder = REMOVAL_TOOLS.get(basename(path))
    return folder is not None and folder in path.lower()


def btr_signal(event: TelemetryEvent) -> str | None:
    """ "stream" or "args" when the event stages a boot-time removal list, else None."""
    if event.table == "Event" and event.channel == SYSMON and event.event_id in (13, 15):
        if field(event, "ProcessId") == "4":
            return None
        if event.event_id == 15:
            target = field(event, "TargetFilename").lower()
            ok = target.endswith(STREAM) and not is_removal_tool(field(event, "Image"))
            return "stream" if ok else None
        key, data = field(event, "TargetObject").lower(), field(event, "Details").lower()
        ok = "\\services\\" in key and key.endswith("\\args") and data.endswith(STREAM)
        return "args" if ok else None
    if event.table == "DeviceFileEvents":
        name = field(event, "FileName", "FolderPath").lower()
        process = field(event, "InitiatingProcessFolderPath", "InitiatingProcessFileName")
        ok = name.endswith(STREAM) and not is_removal_tool(process)
        return "stream" if ok and field(event, "InitiatingProcessId") != "4" else None
    if event.table == "DeviceRegistryEvents":
        key = field(event, "RegistryKey").lower()
        name = field(event, "RegistryValueName").lower()
        data = field(event, "RegistryValueData").lower()
        ok = "\\services\\" in key and name == "args" and data.endswith(STREAM)
        return "args" if ok else None
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    tables = ["Event", "DeviceFileEvents", "DeviceRegistryEvents"]
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [(e, s) for e in events if (s := btr_signal(e)) is not None]
    labels = {id(e): s for e, s in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((e for e, _ in hits), gap):
        kinds = {labels[id(e)] for e in burst}
        confidence = 0.95 if len(kinds) > 1 else (0.9 if "stream" in kinds else 0.85)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                summary="Boot-time removal list staged outside Defender ("
                + " and ".join(
                    {"stream": ":changelist stream written", "args": "service Args set"}[k]
                    for k in sorted(kinds, reverse=True)
                )
                + "); Defender's own driver may delete security files at the next boot",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
