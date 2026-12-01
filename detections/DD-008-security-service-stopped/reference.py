"""DD-008 Security service stopped or disabled: Python reference for sentinel.kql.

Signals for services in ``security_products.yaml`` (Defender, MDE, Sysmon, Event Log):

* System 7040 (Service Control Manager): start type changed **to disabled**. Strongest.
* System 7036: the service entered the **stopped** state.
* Sysmon 4: Sysmon service state **Stopped**.
* System 7034: the service terminated unexpectedly (weaker: crashes happen, but EDR
  services crashing right after a driver load is how BYOVD killers look).

Not alerts:
* a stop followed by the same product running again within ``restart_grace_minutes``
  (upgrades, restarts);
* stops within ``shutdown_grace_minutes`` before a shutdown (User32 1074 or EventLog 6006).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Literal

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, load_catalog
from daredevil.senses.tripwire import bursts, event_evidence, field

Kind = Literal["disabled", "stopped", "crashed", "running"]
SYSTEM = "System"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
CONFIDENCE = {"disabled": 0.9, "stopped": 0.85, "crashed": 0.7}


def service_change(event: TelemetryEvent, catalog: Catalog) -> tuple[Kind, str] | None:
    """(what happened, product) for a security-service state change, else None."""
    if event.table != "Event":
        return None
    if event.channel == SYSMON_CHANNEL and event.event_id == 4:
        state = field(event, "State").lower()
        if state in ("stopped", "started"):
            return ("stopped" if state == "stopped" else "running"), "Sysinternals Sysmon"
        return None
    if event.channel != SYSTEM or event.event_id not in (7036, 7040, 7034):
        return None
    product = None
    for name in (field(event, "ServiceName"), field(event, "param4"), field(event, "param1")):
        if name and (product := catalog.service(name)):
            break
    if product is None:
        return None
    if event.event_id == 7040:
        return ("disabled", product) if field(event, "param3").lower() == "disabled" else None
    if event.event_id == 7034:
        return "crashed", product
    state = field(event, "param2").lower()
    if state == "stopped":
        return "stopped", product
    if state == "running":
        return "running", product
    return None


def is_shutdown(event: TelemetryEvent) -> bool:
    return (
        event.table == "Event"
        and event.channel == SYSTEM
        and (event.event_id == 6006 or (event.event_id == 1074 and event.provider == "User32"))
    )


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    cfg = ctx.settings.tripwire
    grace = timedelta(minutes=cfg.restart_grace_minutes)
    shutdown_grace = timedelta(minutes=cfg.shutdown_grace_minutes)
    events = ctx.source.events(ctx.start, ctx.end, tables=["Event"])
    changes = [(e, c) for e in events if (c := service_change(e, catalog)) is not None]
    shutdowns = [e for e in events if is_shutdown(e)]

    def restarted(stop: TelemetryEvent, product: str) -> bool:
        return any(
            kind == "running" and e.host_id == stop.host_id and p == product
            and stop.time <= e.time <= stop.time + grace
            for e, (kind, p) in changes
        )  # fmt: skip

    def shutting_down(stop: TelemetryEvent) -> bool:
        return any(
            s.host_id == stop.host_id and stop.time - shutdown_grace <= s.time
            and s.time <= stop.time + shutdown_grace
            for s in shutdowns
        )  # fmt: skip

    hits: list[tuple[TelemetryEvent, Kind, str]] = []
    for event, (kind, product) in changes:
        if kind == "running":
            continue
        if kind == "stopped" and (restarted(event, product) or shutting_down(event)):
            continue
        hits.append((event, kind, product))
    labels = {id(e): (k, p) for e, k, p in hits}

    findings = []
    for burst in bursts((e for e, _, _ in hits), timedelta(minutes=cfg.burst_minutes)):
        what = [labels[id(e)] for e in burst]
        kinds = {k for k, _ in what}
        products = sorted({p for _, p in what})
        confidence = max(CONFIDENCE[k] for k in kinds) + (0.05 if len(kinds) > 1 else 0.0)
        verbs = " and ".join(k for k in ("disabled", "stopped", "crashed") if k in kinds)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                severity="medium" if kinds == {"crashed"} else "high",
                summary=f"{', '.join(products)} {verbs}",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
