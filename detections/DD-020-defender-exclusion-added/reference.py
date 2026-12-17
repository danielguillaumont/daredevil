"""DD-020 Defender exclusion added: reference for the KQL.

Signals:

* Defender Operational 5007 (configuration changed) whose ``New Value`` adds a key under
  ``Windows Defender\\Exclusions\\Paths|Extensions|Processes|IpAddresses``;
* a process start running ``Add-MpPreference`` / ``Set-MpPreference`` with ``-Exclusion*``.

Approved exclusions (``blinding.exclusion_allowed``: path prefixes, ``.ext`` extensions or
process names, case-insensitive) are skipped. Confidence 0.9 and high severity for broad
exclusions (a drive root, user, temp or ProgramData folders, or an executable or script
extension); 0.75 and medium otherwise.
"""

from __future__ import annotations

import re
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.process import PROCESS_TABLES, as_process_start
from daredevil.senses.tripwire import bursts, event_evidence, field

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
EXCLUSION_KEY = re.compile(
    r"\\Exclusions\\(?P<kind>Paths|Extensions|Processes|IpAddresses)\\(?P<value>.+?)\s*=",
    re.IGNORECASE,
)
CMDLET = re.compile(
    r"(?:add|set)-mppreference\b.*?-exclusion(?P<kind>path|extension|process|ipaddress)\s+"
    r"(?P<value>\"[^\"]+\"|'[^']+'|\S+)",
    re.IGNORECASE,
)
BROAD_PATH = re.compile(
    r"^[a-z]:\\?$|\\users\\?|\\temp\\?|\\programdata\\?$|\\appdata\\?|^%", re.IGNORECASE
)
BROAD_EXT = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "hta", "sys", "scr"}


def exclusion(event: TelemetryEvent) -> tuple[str, str] | None:
    """(kind, value) for an exclusion added by this event, else None."""
    if event.table == "Event" and event.channel == DEFENDER and event.event_id == 5007:
        match = EXCLUSION_KEY.search(field(event, "New Value", "NewValue"))
        return (match["kind"].lower(), match["value"].strip()) if match else None
    start = as_process_start(event)
    if start is not None:
        match = CMDLET.search(start.command_line)
        if match:
            return match["kind"].lower(), match["value"].strip("\"'")
    return None


def allowed(value: str, approved: list[str]) -> bool:
    v = value.lower()
    return any(v.startswith(a) or v == a.lstrip(".") for a in approved)


def is_broad(kind: str, value: str) -> bool:
    if kind.startswith("extension"):
        return value.lower().lstrip(".") in BROAD_EXT
    if kind.startswith("path"):
        return bool(BROAD_PATH.search(value.rstrip("\\") or value))
    return False


def detect(ctx: DetectionContext) -> list[Finding]:
    approved = [a.lower() for a in ctx.settings.blinding.exclusion_allowed]
    tables = sorted({*PROCESS_TABLES, "Event"})
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [
        (e, x) for e in events
        if (x := exclusion(e)) is not None and not allowed(x[1], approved)
    ]  # fmt: skip
    labels = {id(e): x for e, x in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((e for e, _ in hits), gap):
        added = sorted({labels[id(e)] for e in burst})
        broad = any(is_broad(k, v) for k, v in added)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.9 if broad else 0.75,
                severity="high" if broad else "medium",
                summary="Defender exclusion added: "
                + ", ".join(f"{k} {v}" for k, v in added)
                + (" (broad: malware there is never scanned)" if broad else ""),
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
