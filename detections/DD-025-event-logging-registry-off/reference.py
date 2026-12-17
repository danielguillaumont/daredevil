"""DD-025 Event logging switched off through the registry: reference for the KQL.

Found through recorded data (v4): public OTRF recordings switch Windows event logging off
with registry writes that no v3 rule read. Signals, from Sysmon 12/13 or
``DeviceRegistryEvents``, plus command lines from any process-start table:

* **minint**: the ``Control\\MiniNt`` key created. Windows then believes it is running WinPE
  and the Event Log service stops writing. 0.95.
* **service**: ``Services\\<svc>\\Start`` set to 4 (disabled) for a security or telemetry
  service from ``security_products.yaml``, by anything but ``services.exe`` (whose writes
  System 7040 already reports to DD-008). 0.9.
* **redirect**: ``Services\\EventLog\\<channel>\\File`` pointed outside ``\\winevt\\logs\\``,
  or ``wevtutil set-log ... /logfilename:`` naming such a path. 0.8.
* **cmdline**: ``ProcessCreationIncludeCmdLine_Enabled`` set to 0: process starts keep
  logging but without command lines. 0.75, medium.

One burst per host; the strongest signal sets the confidence.
"""

from __future__ import annotations

import re
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, load_catalog
from daredevil.senses.process import PROCESS_TABLES, as_process_start, basename
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CONFIDENCE = {"minint": 0.95, "service": 0.9, "redirect": 0.8, "cmdline": 0.75}
LABEL = {
    "minint": "MiniNt key created (the Event Log service stops writing)",
    "service": "a logging or security service disabled in the registry",
    "redirect": "an event log redirected to another file",
    "cmdline": "command lines removed from process creation events",
}
SERVICE_START = re.compile(r"\\services\\(?P<svc>[^\\]+)\\start$", re.IGNORECASE)
LOG_FILE = re.compile(r"\\services\\eventlog\\[^\\]+\\file$", re.IGNORECASE)
LOGFILENAME = re.compile(
    r"\b(?:set-log|sl)\b.*?/(?:logfilename|lfn):\"?(?P<path>[^\"]+)", re.IGNORECASE
)
DWORD = re.compile(r"0x(?P<hex>[0-9a-f]+)", re.IGNORECASE)


def dword(details: str) -> int | None:
    """``DWORD (0x00000004)`` (Sysmon) or ``4`` (Defender) as an int."""
    text = details.strip()
    if text.isdigit():
        return int(text)
    match = DWORD.search(text)
    return int(match["hex"], 16) if match else None


def default_log_path(path: str) -> bool:
    return "\\winevt\\logs\\" in path.lower()


def registry_write(event: TelemetryEvent) -> tuple[str, str, str, str] | None:
    """(action, key path, data, writer) for a registry event, else None."""
    if event.table == "Event" and event.channel == SYSMON and event.event_id in (12, 13):
        action = "create" if field(event, "EventType").lower() == "createkey" else "set"
        if event.event_id == 13:
            action = "set"
        return action, field(event, "TargetObject"), field(event, "Details"), field(event, "Image")
    if event.table == "DeviceRegistryEvents":
        action_type = field(event, "ActionType")
        key = field(event, "RegistryKey")
        name = field(event, "RegistryValueName")
        writer = field(event, "InitiatingProcessFolderPath", "InitiatingProcessFileName")
        if action_type == "RegistryKeyCreated":
            return "create", key, "", writer
        if action_type == "RegistryValueSet":
            return "set", f"{key}\\{name}", field(event, "RegistryValueData"), writer
    return None


def signal(event: TelemetryEvent, catalog: Catalog) -> str | None:
    start = as_process_start(event)
    if start is not None:
        cmd = start.command_line.lower()
        if " add" in cmd and "\\control\\minint" in cmd:
            return "minint"
        if "processcreationincludecmdline_enabled" in cmd and re.search(r"/d\s+0\b", cmd):
            return "cmdline"
        match = LOGFILENAME.search(start.command_line)
        if match and not default_log_path(match["path"]):
            return "redirect"
        return None
    write = registry_write(event)
    if write is None:
        return None
    action, key, data, writer = write
    lowered = key.lower().rstrip("\\")
    if lowered.endswith("\\control\\minint") or "\\control\\minint\\" in lowered:
        return "minint"
    if action != "set":
        return None
    service = SERVICE_START.search(lowered)
    if service and dword(data) == 4 and basename(writer) != "services.exe":
        return "service" if catalog.service(service["svc"]) else None
    if LOG_FILE.search(lowered) and data and not default_log_path(data):
        return "redirect"
    if lowered.endswith("\\processcreationincludecmdline_enabled") and dword(data) == 0:
        return "cmdline"
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    tables = sorted({*PROCESS_TABLES, "Event", "DeviceRegistryEvents"})
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [(e, s) for e in events if (s := signal(e, catalog)) is not None]
    labels = {id(e): s for e, s in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((e for e, _ in hits), gap):
        kinds = sorted({labels[id(e)] for e in burst}, key=lambda k: -CONFIDENCE[k])
        confidence = CONFIDENCE[kinds[0]]
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                severity="high" if confidence >= 0.8 else "medium",
                summary="Event logging switched off through the registry: "
                + "; ".join(LABEL[k] for k in kinds),
                evidence=[event_evidence(e) for e in burst[:10]],
            )
        )
    return findings
