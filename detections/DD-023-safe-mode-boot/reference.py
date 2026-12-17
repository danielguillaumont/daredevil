"""DD-023 Safe mode boot configured: reference for the KQL.

Most security agents do not run in safe mode. Ransomware sets the next boot to safe mode,
registers its own service to start there, and reboots. Signals:

* ``bcdedit`` setting ``safeboot`` (not ``/deletevalue``): 0.9;
* a new key under ``Control\\SafeBoot\\Minimal`` or ``\\Network`` (Sysmon 12/13 or
  ``DeviceRegistryEvents``) written by anything but the Windows installers: 0.75;
* both in one burst: 0.95.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.process import as_process_start, basename
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSMON = "Microsoft-Windows-Sysmon/Operational"
INSTALLERS = {"trustedinstaller.exe", "tiworker.exe", "msiexec.exe", "services.exe"}
SAFEBOOT_KEYS = ("\\control\\safeboot\\minimal\\", "\\control\\safeboot\\network\\")


def safe_mode(event: TelemetryEvent) -> str | None:
    """ "bcdedit" or "registry" when the event prepares a safe-mode boot, else None."""
    start = as_process_start(event)
    if start is not None:
        cmd = start.command_line.lower()
        is_bcdedit = start.name == "bcdedit.exe" or "bcdedit" in cmd
        if is_bcdedit and "safeboot" in cmd and "/set" in cmd and "/deletevalue" not in cmd:
            return "bcdedit"
        return None
    if event.table == "Event" and event.channel == SYSMON and event.event_id in (12, 13):
        key = field(event, "TargetObject").lower() + "\\"
        process = basename(field(event, "Image"))
        created = event.event_id == 13 or field(event, "EventType").lower() == "createkey"
        ok = created and any(k in key for k in SAFEBOOT_KEYS) and process not in INSTALLERS
        return "registry" if ok else None
    if event.table == "DeviceRegistryEvents":
        key = field(event, "RegistryKey").lower() + "\\"
        process = field(event, "InitiatingProcessFileName").lower()
        action = field(event, "ActionType")
        ok = action in ("RegistryKeyCreated", "RegistryValueSet") and any(
            k in key for k in SAFEBOOT_KEYS
        )
        return "registry" if ok and process not in INSTALLERS else None
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    tables = ["DeviceProcessEvents", "Event", "SecurityEvent", "DeviceRegistryEvents"]
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [(e, s) for e in events if (s := safe_mode(e)) is not None]
    labels = {id(e): s for e, s in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((e for e, _ in hits), gap):
        kinds = {labels[id(e)] for e in burst}
        confidence = 0.95 if len(kinds) > 1 else (0.9 if "bcdedit" in kinds else 0.75)
        parts = []
        if "bcdedit" in kinds:
            parts.append("next boot set to safe mode (bcdedit safeboot)")
        if "registry" in kinds:
            parts.append("service registered to start in safe mode")
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                severity="high" if confidence >= 0.9 else "medium",
                summary="; ".join(parts) + ": most security agents do not run in safe mode",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
