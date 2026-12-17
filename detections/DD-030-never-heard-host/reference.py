"""DD-030 Never-heard host: Python reference for sentinel.kql.

Every other detection compares a host with its own past. A host that never sent EDR telemetry
has no past: it is invisible to all of them. The inventory (``coverage.inventory``) says which
hosts should exist; the other senses say which of them are alive.

1. Expected hosts from the inventory (CSV or Entra export). No inventory, no findings.
2. Hosts the EDR sense has ever reported, over the whole history read (up to 28 days).
3. An expected host the EDR never reported, that another sense (DNS, identity, network,
   event log) saw in at least ``coverage.never_heard_min_windows`` windows of this hunt, is a
   finding: alive on the network, unmonitored on the endpoint.

An expected host no sense sees is a stale inventory row, not a finding: ``daredevil coverage``
lists it.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from daredevil.coverage.inventory import expected_hosts
from daredevil.detections.context import DetectionContext
from daredevil.models import SENSES, Finding, Sense, SenseReading

OTHER_SENSES: list[Sense] = [s for s in SENSES if s != "edr"]


def _readings(ctx: DetectionContext, start: datetime, senses: list[Sense]) -> list[SenseReading]:
    """Readings for every known host, plus inventory hosts the source doesn't list."""
    known = {h.host_id for h in ctx.source.hosts()}
    out = ctx.source.readings(start, ctx.end, senses=senses)
    for host in expected_hosts(ctx.settings, ctx.source):
        if host.host_id not in known:
            out += ctx.source.readings(start, ctx.end, host_id=host.host_id, senses=senses)
    return out


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.coverage
    inventory = expected_hosts(ctx.settings, ctx.source)
    if not inventory:
        return []
    heard = {r.host_id for r in _readings(ctx, ctx.history_start, ["edr"]) if r.event_count > 0}
    alive: dict[str, list[SenseReading]] = defaultdict(list)
    for r in _readings(ctx, ctx.start, OTHER_SENSES):
        if r.event_count > 0:
            alive[r.host_id].append(r)
    step = timedelta(minutes=ctx.source.window_minutes)
    findings: list[Finding] = []
    for host in sorted(inventory, key=lambda h: h.host_id):
        if host.host_id in heard:
            continue
        seen = sorted(alive.get(host.host_id, []), key=lambda r: r.window_start)
        windows = sorted({r.window_start for r in seen})
        if len(windows) < cfg.never_heard_min_windows:
            continue  # seen nowhere: a stale inventory row, not an unmonitored host
        senses = sorted({r.sense for r in seen})
        days = (ctx.end - ctx.history_start).days
        findings.append(
            ctx.finding(
                host_id=host.host_id,
                first_seen=windows[0],
                last_seen=windows[-1] + step,
                confidence=min(0.75 + 0.05 * len(senses), 0.9),
                summary=(
                    f"{host.name} is in the inventory and {', '.join(senses)} saw it in "
                    f"{len(windows)} window(s), but the EDR has not reported it once in "
                    f"{days} days: the host is unmonitored and every baseline rule is blind to it"
                ),
                evidence=[
                    {
                        "type": "inventory",
                        "name": host.name,
                        "owner": host.owner,
                        "group": host.group,
                        "os": host.os,
                    },
                    {
                        "type": "senses_seen",
                        "senses": senses,
                        "windows": len(windows),
                        "events": sum(r.event_count for r in seen),
                        "edr_history_days": days,
                    },
                ],
                senses_silent=["edr"],
                senses_active=senses,
            )
        )
    return findings
