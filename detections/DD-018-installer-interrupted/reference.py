"""DD-018 Security agent left stopped by an interrupted installer: reference for the KQL.

A finding needs all three, on one host:

1. System 7036: a service in ``security_products.yaml`` entered the **stopped** state;
2. an installer (``blinding.installer_names``, default ``msiexec.exe``) started within
   ``blinding.install_lookback_minutes`` before the stop;
3. the same product is not **running** again within ``blinding.install_return_minutes``.
   A stop too close to the end of the data to tell is left for the next run.

Confidence 0.8. 0.9 when a ``taskkill`` or ``Stop-Process`` aimed at the installer ran between
the installer start and the deadline: that is the interruption itself.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, load_catalog
from daredevil.senses.process import PROCESS_TABLES, ProcessStart, process_starts
from daredevil.senses.tripwire import event_evidence, field

SYSTEM = "System"
KILLERS = ("taskkill.exe", "powershell.exe", "pwsh.exe")


def service_state(event: TelemetryEvent, catalog: Catalog) -> tuple[str, str] | None:
    """(state, product) for a 7036 on a security service, else None."""
    if event.table != "Event" or event.channel != SYSTEM or event.event_id != 7036:
        return None
    for name in (field(event, "ServiceName"), field(event, "param1")):
        if name and (product := catalog.service(name)):
            state = field(event, "param2").lower()
            return (state, product) if state in ("stopped", "running") else None
    return None


def kills_installer(start: ProcessStart, installers: set[str]) -> bool:
    cmd = start.command_line.lower()
    if start.name not in KILLERS or not any(i.removesuffix(".exe") in cmd for i in installers):
        return False
    return start.name == "taskkill.exe" or "stop-process" in cmd


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    cfg = ctx.settings.blinding
    installers = {i.lower() for i in cfg.installer_names}
    lookback = timedelta(minutes=cfg.install_lookback_minutes)
    deadline = timedelta(minutes=cfg.install_return_minutes)

    events = ctx.source.events(ctx.start - lookback, ctx.end, tables=["Event"])
    states = [(e, s) for e in events if (s := service_state(e, catalog)) is not None]
    procs = process_starts(
        ctx.source.events(ctx.start - lookback, ctx.end, tables=list(PROCESS_TABLES))
    )
    findings: list[Finding] = []
    reported: set[tuple[str, str]] = set()
    for stop, (state, product) in states:
        if state != "stopped" or not ctx.start <= stop.time < ctx.end:
            continue
        if stop.time + deadline > ctx.end or (stop.host_id, product) in reported:
            continue
        back = any(
            e.host_id == stop.host_id and p == product and s == "running"
            and stop.time < e.time <= stop.time + deadline
            for e, (s, p) in states
        )  # fmt: skip
        if back:
            continue
        host_procs = [p for p in procs if p.host_id == stop.host_id]
        install = [
            p for p in host_procs
            if p.name in installers and stop.time - lookback <= p.time <= stop.time
        ]  # fmt: skip
        if not install:
            continue
        kills = [
            p for p in host_procs
            if kills_installer(p, installers)
            and install[0].time <= p.time <= stop.time + deadline
        ]  # fmt: skip
        reported.add((stop.host_id, product))
        evidence = sorted([install[0].event, stop, *(k.event for k in kills)], key=lambda e: e.time)
        findings.append(
            ctx.finding(
                host_id=stop.host_id,
                first_seen=install[0].time,
                last_seen=evidence[-1].time,
                confidence=0.9 if kills else 0.8,
                summary=f"{product} stopped during {install[0].name} and was not running "
                f"{cfg.install_return_minutes} min later"
                + (f"; {kills[0].name} ended the installer" if kills else ""),
                evidence=[event_evidence(e) for e in evidence],
            )
        )
    return findings
