"""DD-028 Phantom isolation: Python reference for sentinel.kql.

Isolating a device in Defender for Endpoint cuts it off from everything except the Defender
service. The portal shows the action as *Succeeded*. If the host keeps resolving other names
through the corporate DNS server afterwards, the isolation did not hold: the WFP filters were
removed, the sensor was lied to, or the action never reached the host. The SOC believes the
fire is contained while the attacker keeps working.

1. Isolation periods per host from ``MdeMachineActions`` (Defender API machine actions, see
   ``sources/mdeapi.py``): an ``Isolate`` action with status ``Succeeded`` opens one, a
   ``Unisolate`` with status ``Succeeded`` closes it.
2. From ``contradictions.isolation_grace_minutes`` after the isolation (filters take a moment
   and queued lookups drain), count the host's ``DnsEvents`` queries for names that are *not*
   Defender cloud domains (``security_products.yaml``).
3. ``contradictions.isolation_min_queries`` of them is a finding.

Only the corporate DNS server's log is used: it is outside the host, so whatever was done to the
host cannot hide the lookups from it.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import load_catalog
from daredevil.senses.tripwire import field

ACTIONS = "MdeMachineActions"
MAX_EVIDENCE = 10


def periods(
    actions: list[TelemetryEvent], end: datetime
) -> dict[str, list[tuple[TelemetryEvent, datetime]]]:
    """host -> [(isolate action, released at or ``end``)] for succeeded actions, oldest first."""
    out: dict[str, list[tuple[TelemetryEvent, datetime]]] = {}
    open_: dict[str, TelemetryEvent] = {}
    for action in sorted(actions, key=lambda e: e.time):
        if action.table != ACTIONS or field(action, "status").lower() != "succeeded":
            continue
        kind = field(action, "type").lower()
        host = action.host_id
        if kind == "isolate" and host not in open_:
            open_[host] = action
        elif kind == "unisolate" and host in open_:
            out.setdefault(host, []).append((open_.pop(host), action.time))
    for host, action in open_.items():
        out.setdefault(host, []).append((action, end))
    return out


def action_evidence(action: TelemetryEvent) -> dict[str, Any]:
    return {
        "type": "machine_action",
        "action": field(action, "type"),
        "status": field(action, "status"),
        "time": action.time.isoformat(),
        "requestor": field(action, "requestor"),
        "id": field(action, "id"),
    }


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.contradictions
    catalog = load_catalog(ctx.settings)
    grace = timedelta(minutes=cfg.isolation_grace_minutes)
    actions = ctx.source.events(ctx.history_start, ctx.end, tables=[ACTIONS])
    findings: list[Finding] = []
    for host, spans in sorted(periods(actions, ctx.end).items()):
        for action, released in spans:
            lo, hi = action.time + grace, released
            if hi <= ctx.start or lo >= hi:
                continue
            dns = ctx.source.events(max(lo, ctx.start), hi, host_id=host, tables=["DnsEvents"])
            lookups = [e for e in dns if not catalog.is_edr_domain(field(e, "Name"))]
            if len(lookups) < cfg.isolation_min_queries:
                continue
            names = sorted({field(e, "Name").lower() for e in lookups})
            extra = len(lookups) - cfg.isolation_min_queries
            findings.append(
                ctx.finding(
                    host_id=host,
                    first_seen=lookups[0].time,
                    last_seen=lookups[-1].time,
                    confidence=min(0.85 + 0.01 * extra, 0.95),
                    summary=(
                        f"Defender reports the host isolated since {action.time:%Y-%m-%d %H:%M} "
                        f"UTC, yet it made {len(lookups)} DNS lookups for {len(names)} other "
                        "name(s) through the corporate DNS server: the isolation is not holding"
                    ),
                    evidence=[
                        action_evidence(action),
                        *(
                            {
                                "type": "dns_lookup",
                                "time": e.time.isoformat(),
                                "name": field(e, "Name"),
                                "client_ip": field(e, "ClientIP"),
                            }
                            for e in lookups[:MAX_EVIDENCE]
                        ),
                    ],
                    senses_active=["dns"],
                )
            )
    return findings
