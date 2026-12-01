"""DD-005 Defender real-time protection disabled: Python reference for sentinel.kql.

Signals, strongest first:
* Defender Operational 5001: real-time protection was disabled.
* Defender Operational 5007: configuration changed, and the new value sets one of the
  real-time protection switches (``Disable*``) to 0x1. Turning them back to 0x0 is ignored.
* MDE DeviceRegistryEvents: the same switch written to 1.
* Defender Operational 3002 (real-time protection failed) and 5008 (engine failed): weaker,
  since faults happen without an attacker.

Hits on one host within ``tripwire.burst_minutes`` become one finding.
"""

from __future__ import annotations

import re
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field

DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
RTP_SWITCHES = {
    "DisableRealtimeMonitoring",
    "DisableBehaviorMonitoring",
    "DisableOnAccessProtection",
    "DisableIOAVProtection",
    "DisableScriptScanning",
    "DisableAntiSpyware",
    "DisableAntiVirus",
}
SWITCH_ON = re.compile(r"\\(Disable\w+) = 0x0*1\b", re.IGNORECASE)


def classify(event: TelemetryEvent) -> tuple[str, float] | None:
    """Return (what happened, confidence) if the event disables real-time protection."""
    if event.table == "Event" and event.channel == DEFENDER_CHANNEL:
        if event.event_id == 5001:
            return "real-time protection disabled (5001)", 0.95
        if event.event_id == 5007:
            match = SWITCH_ON.search(field(event, "New Value", "NewValue"))
            if match and match.group(1) in RTP_SWITCHES:
                return f"{match.group(1)} set to 1 (5007)", 0.9
        if event.event_id == 3002:
            return "real-time protection feature failed (3002)", 0.6
        if event.event_id == 5008:
            return "antimalware engine failed (5008)", 0.5
    if event.table == "DeviceRegistryEvents":
        name = field(event, "RegistryValueName")
        if name in RTP_SWITCHES and field(event, "RegistryValueData") == "1":
            return f"{name} written as 1 (registry)", 0.9
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    candidates = ctx.source.events(ctx.start, ctx.end, tables=["Event", "DeviceRegistryEvents"])
    hits = [(e, c) for e in candidates if (c := classify(e)) is not None]
    labels = {id(e): c for e, c in hits}
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)

    findings = []
    for burst in bursts((e for e, _ in hits), gap):
        what = [labels[id(e)] for e in burst]
        strongest = max(conf for _, conf in what)
        distinct = sorted({text for text, _ in what})
        confidence = min(0.99, strongest + 0.03 * (len(distinct) - 1))
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                severity="high" if strongest >= 0.9 else "medium",
                summary="Defender protection turned off: " + "; ".join(distinct),
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
