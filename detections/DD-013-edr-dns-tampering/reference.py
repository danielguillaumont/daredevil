"""DD-013 EDR DNS tampering: Python reference for sentinel.kql.

Two ways to see EDR cloud domains being sinkholed (hosts file, local DNS policy, rogue
resolver):

* **Sinkhole answer.** Sysmon 22 (DNS query) for a domain in ``security_products.yaml`` whose
  answers include a sinkhole address (0.0.0.0, 127.0.0.1, ::, ::1). Confidence 0.9.
* **Hosts edit, then the domains vanish.** A write to ``...\\drivers\\etc\\hosts`` (Sysmon 11
  or MDE DeviceFileEvents), after which the host's EDR-domain lookups disappear from the
  corporate DNS log for ``tripwire.dns_vanish_minutes`` even though the host made at least
  ``dns_min_prior_queries`` of them in the 24 hours before, while the host's DNS sense stays
  active (so it did not simply leave the network). Confidence 0.8.

Both on one host: 0.95. A hosts-file write on its own is not an alert (admins edit it).
"""

from __future__ import annotations

from datetime import datetime, timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, is_sinkhole, load_catalog
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSMON = "Microsoft-Windows-Sysmon/Operational"
HOSTS_SUFFIX = "\\drivers\\etc\\hosts"
MAX_EVIDENCE = 10


def answers(query_results: str) -> list[str]:
    """Addresses in a Sysmon 22 QueryResults string (``type: 5 x;::ffff:1.2.3.4;``)."""
    parts = (p.strip() for p in query_results.split(";"))
    return [p.removeprefix("::ffff:") for p in parts if p and not p.startswith("type:")]


def sinkholed_query(event: TelemetryEvent, catalog: Catalog) -> bool:
    if event.table != "Event" or event.channel != SYSMON or event.event_id != 22:
        return False
    if not catalog.is_edr_domain(field(event, "QueryName")):
        return False
    return any(is_sinkhole(a) for a in answers(field(event, "QueryResults")))


def hosts_write(event: TelemetryEvent) -> bool:
    if event.table == "Event" and event.channel == SYSMON and event.event_id == 11:
        path = field(event, "TargetFilename")
    elif event.table == "DeviceFileEvents":
        path = f"{field(event, 'FolderPath')}\\{field(event, 'FileName')}"
    else:
        return False
    return path.lower().rstrip("\\").endswith(HOSTS_SUFFIX)


def edr_lookup(event: TelemetryEvent, catalog: Catalog) -> bool:
    return event.table == "DnsEvents" and catalog.is_edr_domain(field(event, "Name"))


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    cfg = ctx.settings.tripwire
    vanish = timedelta(minutes=cfg.dns_vanish_minutes)
    prior_span = timedelta(hours=24)
    events = ctx.source.events(
        ctx.start - prior_span, ctx.end, tables=["Event", "DeviceFileEvents", "DnsEvents"]
    )
    lookups: dict[str, list[datetime]] = {}
    for event in events:
        if edr_lookup(event, catalog):
            lookups.setdefault(event.host_id, []).append(event.time)

    def dns_active(host_id: str, start: datetime, end: datetime) -> bool:
        readings = ctx.source.readings(start, end, host_id=host_id, senses=["dns"])
        return sum(r.event_count for r in readings) > 0

    def vanished(write: TelemetryEvent) -> bool:
        end = write.time + vanish
        if end > ctx.end:
            return False  # not enough data yet to say the lookups stopped
        times = lookups.get(write.host_id, [])
        before = sum(1 for t in times if write.time - prior_span <= t < write.time)
        after = sum(1 for t in times if write.time <= t < end)
        return (
            before >= cfg.dns_min_prior_queries
            and after == 0
            and dns_active(write.host_id, write.time, end)
        )

    labels: dict[int, str] = {}
    hits: list[TelemetryEvent] = []
    for event in events:
        if event.time < ctx.start:
            continue
        if sinkholed_query(event, catalog):
            labels[id(event)] = "sinkhole"
            hits.append(event)
        elif hosts_write(event) and vanished(event):
            labels[id(event)] = "vanish"
            hits.append(event)

    findings = []
    for burst in bursts(hits, timedelta(minutes=cfg.burst_minutes)):
        kinds = {labels[id(e)] for e in burst}
        domains = sorted(
            {field(e, "QueryName").lower() for e in burst if labels[id(e)] == "sinkhole"}
        )
        parts = []
        if "vanish" in kinds:
            parts.append(
                f"hosts file edited, then EDR domains vanished from DNS for "
                f"{cfg.dns_vanish_minutes} min"
            )
        if domains:
            parts.append(f"EDR domains resolve to a sinkhole: {', '.join(domains)}")
        confidence = 0.95 if len(kinds) > 1 else (0.9 if "sinkhole" in kinds else 0.8)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=confidence,
                summary="; ".join(parts),
                evidence=[event_evidence(e) for e in burst[:MAX_EVIDENCE]],
            )
        )
    return findings
