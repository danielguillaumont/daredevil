"""DD-004 Fake AV registered in Security Center: Python reference for sentinel.kql.

A product other than Defender reports itself to Windows Security Center as on (Application
log, source SecurityCenter, event 15). That is trusted only when the product is a known
antivirus *and* Windows Installer logged its install on the same host within
``tripwire.av_install_lookback_hours`` before. Otherwise it is a finding, stronger when Defender
then steps down (Defender Operational 5010/5012/5001 within ``defender_stepdown_minutes``).

VERIFY-IN-LAB: the SecurityCenter 15 data layout and which Defender events mark passive mode.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import load_catalog
from daredevil.senses.tripwire import event_evidence, field

APPLICATION = "Application"
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
STEPDOWN_IDS = {5001, 5010, 5012}
INSTALL_IDS = {11707, 1033}


def registered_product(event: TelemetryEvent) -> str | None:
    if event.table != "Event" or event.channel != APPLICATION or event.event_id != 15:
        return None
    if event.provider and event.provider != "SecurityCenter":
        return None
    if "STATE_ON" not in field(event, "param2", "State").upper():
        return None
    return field(event, "param1", "Product") or None


def installs(event: TelemetryEvent, product: str) -> bool:
    if event.table != "Event" or event.channel != APPLICATION:
        return False
    if event.event_id not in INSTALL_IDS:
        return False
    text = " ".join(str(v) for v in event.fields.values()).lower()
    return product.lower() in text


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    cfg = ctx.settings.tripwire
    lookback = timedelta(hours=cfg.av_install_lookback_hours)
    stepdown = timedelta(minutes=cfg.defender_stepdown_minutes)
    events = ctx.source.events(ctx.start - lookback, ctx.end, tables=["Event"])

    findings = []
    for event in events:
        product = registered_product(event)
        if product is None or catalog.is_defender(product) or not ctx.start <= event.time:
            continue
        host_events = [e for e in events if e.host_id == event.host_id]
        installed = [
            e for e in host_events if event.time - lookback <= e.time <= event.time
            and installs(e, product)
        ]  # fmt: skip
        known = catalog.is_wsc_known(product)
        if known and installed:
            continue
        stepped_down = [
            e for e in host_events
            if e.channel == DEFENDER_CHANNEL and e.event_id in STEPDOWN_IDS
            and event.time <= e.time <= event.time + stepdown
        ]  # fmt: skip
        confidence = 0.75 + (0.15 if stepped_down else 0.0) + (0.0 if known else 0.05)
        why = "unknown product" if not known else "no matching install"
        then = "; Defender stepped down" if stepped_down else ""
        findings.append(
            ctx.finding(
                host_id=event.host_id,
                first_seen=event.time,
                last_seen=max([event.time, *(e.time for e in stepped_down)]),
                confidence=confidence,
                severity="high" if stepped_down or not known else "medium",
                summary=f"'{product}' registered as antivirus in Security Center ({why}){then}",
                evidence=[event_evidence(e) for e in [event, *stepped_down]],
            )
        )
    return findings
