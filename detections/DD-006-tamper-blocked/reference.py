"""DD-006 Tamper Protection blocked a change: Python reference for sentinel.kql.

* Defender Operational 5013: "Tamper protection blocked a change to Microsoft Defender
  Antivirus" (the event states which setting).
* MDE DeviceEvents ``ActionType == "TamperingAttempt"``.

A blocked attempt is still an attempt: someone with admin rights tried to switch protection
off. The one benign pattern is a policy conflict: the same setting blocked on
``tripwire.fleet_min_hosts`` or more hosts within ``fleet_window_minutes`` (a stale GPO or
Intune profile fighting Tamper Protection on every refresh). Those are dropped.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field

DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"


def blocked_setting(event: TelemetryEvent) -> str | None:
    """The setting a tamper block protected ('' if unknown), or None if not a tamper block."""
    if event.table == "Event" and event.channel == DEFENDER_CHANNEL and event.event_id == 5013:
        # VERIFY-IN-LAB: 5013 field names; "Value" assumed to carry the blocked setting.
        return field(event, "Value", "New Value", "Setting")
    if event.table == "DeviceEvents" and field(event, "ActionType") == "TamperingAttempt":
        try:
            extra = json.loads(field(event, "AdditionalFields", default="{}"))
        except json.JSONDecodeError:
            extra = {}
        return str(extra.get("Target", "")) if isinstance(extra, dict) else ""
    return None


def setting_key(setting: str) -> str:
    """Normalise ``...\\DisableRealtimeMonitoring = 0x1`` and ``DisableRealtimeMonitoring``."""
    leaf = setting.split("=")[0].strip().rstrip("\\").split("\\")[-1]
    return leaf.lower()


def fleet_conflicts(
    hits: list[tuple[TelemetryEvent, str]], min_hosts: int, window: timedelta
) -> set[int]:
    """ids of events that belong to a same-setting block seen on >= min_hosts hosts."""
    by_setting: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for event, setting in hits:
        if setting:
            by_setting[setting_key(setting)].append(event)
    drop: set[int] = set()
    for events in by_setting.values():
        events.sort(key=lambda e: e.time)
        for anchor in events:
            near = [e for e in events if abs(e.time - anchor.time) <= window]
            if len({e.host_id for e in near}) >= min_hosts:
                drop.update(id(e) for e in near)
    return drop


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.tripwire
    events = ctx.source.events(ctx.start, ctx.end, tables=["Event", "DeviceEvents"])
    hits = [(e, s) for e in events if (s := blocked_setting(e)) is not None]
    conflicts = fleet_conflicts(
        hits, cfg.fleet_min_hosts, timedelta(minutes=cfg.fleet_window_minutes)
    )
    kept = [(e, s) for e, s in hits if id(e) not in conflicts]
    settings = {id(e): s for e, s in kept}

    findings = []
    for burst in bursts((e for e, _ in kept), timedelta(minutes=cfg.burst_minutes)):
        names = sorted({setting_key(settings[id(e)]) for e in burst} - {""})
        sources = {e.table for e in burst}
        confidence = 0.9 if "Event" in sources else 0.85
        if len(sources) > 1:
            confidence += 0.05
        what = ", ".join(names) if names else "a Defender setting"
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                summary=f"Tamper Protection blocked a change to {what}",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
