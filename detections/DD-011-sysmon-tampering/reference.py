"""DD-011 Sysmon tampering: Python reference for sentinel.kql.

* **Unexpected configuration.** Sysmon 16 (configuration state changed) with a SHA256 that the
  host has not reported before in the baseline history, that is not in
  ``tripwire.sysmon_config_hashes``, and that is not part of a fleet roll-out (the same hash on
  ``fleet_min_hosts`` hosts within ``fleet_window_minutes``). A host with no earlier Sysmon 16
  in the history is skipped: there is nothing to compare with.
* **Sysmon stopped.** Sysmon 4 state ``Stopped`` with no ``Started`` within
  ``restart_grace_minutes`` and no shutdown (User32 1074 / EventLog 6006) within
  ``shutdown_grace_minutes``.

VERIFY-IN-LAB: Sysmon 4/16 field names (State, ConfigurationFileHash).
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSTEM = "System"
SHA256 = re.compile(r"SHA256=([0-9A-Fa-f]{64})")


def config_hash(event: TelemetryEvent) -> str | None:
    if event.table != "Event" or event.channel != SYSMON or event.event_id != 16:
        return None
    match = SHA256.search(field(event, "ConfigurationFileHash", "Hash"))
    return match.group(1).lower() if match else None


def sysmon_state(event: TelemetryEvent) -> str | None:
    if event.table != "Event" or event.channel != SYSMON or event.event_id != 4:
        return None
    return field(event, "State").lower() or None


def is_shutdown(event: TelemetryEvent) -> bool:
    return (
        event.table == "Event"
        and event.channel == SYSTEM
        and (event.event_id == 6006 or (event.event_id == 1074 and event.provider == "User32"))
    )


def fleet_hashes(
    configs: list[tuple[TelemetryEvent, str]], min_hosts: int, window: timedelta
) -> set[tuple[str, datetime]]:
    """(hash, time) pairs belonging to a roll-out of one hash to >= min_hosts hosts."""
    by_hash: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for event, sha in configs:
        by_hash[sha].append(event)
    fleet: set[tuple[str, datetime]] = set()
    for sha, events in by_hash.items():
        for anchor in events:
            near = [e for e in events if abs(e.time - anchor.time) <= window]
            if len({e.host_id for e in near}) >= min_hosts:
                fleet.update((sha, e.time) for e in near)
    return fleet


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.tripwire
    approved = {h.strip().lower() for h in cfg.sysmon_config_hashes}
    events = ctx.source.events(ctx.history_start, ctx.end, tables=["Event"])
    configs = [(e, h) for e in events if (h := config_hash(e)) is not None]
    fleet = fleet_hashes(configs, cfg.fleet_min_hosts, timedelta(minutes=cfg.fleet_window_minutes))
    restart = timedelta(minutes=cfg.restart_grace_minutes)
    shutdown_grace = timedelta(minutes=cfg.shutdown_grace_minutes)
    shutdowns = [e for e in events if is_shutdown(e)]

    hits: list[tuple[TelemetryEvent, str]] = []
    for event, sha in configs:
        if event.time < ctx.start or sha in approved or (sha, event.time) in fleet:
            continue
        seen = {h for e, h in configs if e.host_id == event.host_id and e.time < event.time}
        if seen and sha not in seen:
            hits.append((event, f"unknown Sysmon configuration (SHA256 {sha[:12]}…)"))

    states = [(e, s) for e in events if (s := sysmon_state(e)) is not None]
    for event, state in states:
        if state != "stopped" or event.time < ctx.start:
            continue
        started = any(
            s == "started" and e.host_id == event.host_id
            and event.time <= e.time <= event.time + restart
            for e, s in states
        )  # fmt: skip
        down = any(
            s.host_id == event.host_id and abs(s.time - event.time) <= shutdown_grace
            for s in shutdowns
        )
        if not started and not down:
            hits.append((event, "Sysmon service stopped"))

    hits.sort(key=lambda h: h[0].time)
    labels = {id(e): why for e, why in hits}
    findings = []
    for burst in bursts((e for e, _ in hits), timedelta(minutes=cfg.burst_minutes)):
        reasons = sorted({labels[id(e)] for e in burst})
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=min(0.85 + 0.1 * (len(reasons) - 1), 0.95),
                summary="; ".join(reasons),
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
