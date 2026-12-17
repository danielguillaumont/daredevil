"""DD-014 Daredevil control tag set on a host: Python reference for sentinel.kql.

Signals, per host:

* **registry**: a ``RegistryValueSet`` on the Defender ``DeviceTagging`` key, value ``Group``,
  whose data contains a control tag (``ignore_tag`` or ``kingpin.lab_marker``). From
  ``DeviceRegistryEvents`` or Sysmon 13. Confidence 0.9: the device tagged itself.
* **inventory**: ``DeviceInfo`` shows ``ignore_tag`` in ``DeviceManualTags`` or
  ``DeviceDynamicTags`` inside the hunt window although the host's earlier DeviceInfo rows did
  not. Confidence 0.8. A host that carried the tag for the whole history is reported once at
  medium severity: it is not being ignored any more, and someone should know why it was.

The lab marker only counts through the registry signal: lab hosts carry it in the inventory
by design (set from the portal).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field

TAGGING_KEY = r"\windows advanced threat protection\devicetagging"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
TAG_COLUMNS = ("DeviceManualTags", "DeviceDynamicTags")


def tags_of(event: TelemetryEvent) -> set[str]:
    """Lower-cased device tags from a DeviceInfo row (list, JSON-ish string or CSV)."""
    found: set[str] = set()
    for column in TAG_COLUMNS:
        value: Any = event.fields.get(column)
        if isinstance(value, list | tuple):
            found.update(str(v).strip().lower() for v in value)
        elif isinstance(value, str):
            cleaned = value.strip("[]")
            found.update(p.strip().strip('"').lower() for p in cleaned.split(",") if p.strip())
    found.discard("")
    return found


def tag_write(event: TelemetryEvent, control: set[str]) -> str | None:
    """The control tag a registry event writes to DeviceTagging\\Group, else None."""
    if event.table == "DeviceRegistryEvents":
        if field(event, "ActionType") != "RegistryValueSet":
            return None
        key, name, data = (
            field(event, "RegistryKey"),
            field(event, "RegistryValueName"),
            field(event, "RegistryValueData"),
        )
    elif event.table == "Event" and event.channel == SYSMON_CHANNEL and event.event_id == 13:
        target = field(event, "TargetObject")
        key, _, name = target.rpartition("\\")
        data = field(event, "Details")
    else:
        return None
    if TAGGING_KEY not in key.lower() or name.lower() != "group":
        return None
    written = {p.strip().lower() for p in data.replace(";", ",").split(",")}
    hit = sorted(written & control)
    return hit[0] if hit else None


def detect(ctx: DetectionContext) -> list[Finding]:
    ignore = ctx.settings.ignore_tag.lower()
    control = {ignore, ctx.settings.kingpin.lab_marker.lower()}
    findings: list[Finding] = []

    # Registry: the device tagged itself.
    writes = ctx.source.events(ctx.start, ctx.end, tables=["DeviceRegistryEvents", "Event"])
    hits = [(e, t) for e in writes if (t := tag_write(e, control)) is not None]
    labels = {id(e): t for e, t in hits}
    registry_hosts: set[str] = set()
    for burst in bursts(
        (e for e, _ in hits), timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    ):
        tags = sorted({labels[id(e)] for e in burst})
        process = field(burst[0], "InitiatingProcessFileName", "Image", default="unknown process")
        registry_hosts.add(burst[0].host_id)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.9,
                summary=f"{process} wrote Defender device tag {', '.join(tags)} through the "
                "DeviceTagging registry value (the device tagged itself)",
                evidence=[event_evidence(e) for e in burst],
            )
        )

    # Inventory: the ignore tag appears in DeviceInfo.
    inventory = ctx.source.events(ctx.history_start, ctx.end, tables=["DeviceInfo"])
    per_host: dict[str, list[TelemetryEvent]] = {}
    for event in inventory:
        per_host.setdefault(event.host_id, []).append(event)
    for host, rows in sorted(per_host.items()):
        if host in registry_hosts:
            continue
        rows.sort(key=lambda e: e.time)
        tagged = [e for e in rows if ctx.start <= e.time < ctx.end and ignore in tags_of(e)]
        if not tagged:
            continue
        before = [e for e in rows if e.time < tagged[0].time]
        newly = any(ignore not in tags_of(e) for e in before)
        findings.append(
            ctx.finding(
                host_id=host,
                first_seen=tagged[0].time,
                last_seen=tagged[-1].time,
                confidence=0.8 if newly else 0.6,
                severity="high" if newly else "medium",
                summary=(
                    f"Device tag {ignore!r} newly applied; Daredevil ignores tags since v2"
                    if newly
                    else f"Host carries device tag {ignore!r}; it no longer suppresses alerts"
                ),
                evidence=[event_evidence(tagged[0])],
            )
        )
    return findings
