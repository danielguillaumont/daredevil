"""DD-003 WFP filter targeting a security process: Python reference for sentinel.kql.

* Security 5447 "A Windows Filtering Platform filter has been changed" with ChangeType Add,
  Action Block, and Conditions naming a binary from ``security_products.yaml``.
* Security 5441 (filter present when the Base Filtering Engine started) with the same match:
  a persistent block filter that survived a reboot. VERIFY-IN-LAB: 5441's field layout.

Permit filters for security binaries are normal (product installs and upgrades). Hits on one
host within ``tripwire.burst_minutes`` become one finding.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, load_catalog
from daredevil.senses.tripwire import bursts, event_evidence, field

EDRSILENCER_FILTER = "Custom Outbound Filter"  # name hard-coded in EDRSilencer's source


def blocked_binary(event: TelemetryEvent, catalog: Catalog) -> str | None:
    """Security binary a block filter targets, else None."""
    if event.table != "SecurityEvent" or event.event_id not in (5447, 5441):
        return None
    if "delet" in field(event, "ChangeType").lower():
        return None
    if "block" not in field(event, "Action").lower():
        return None
    return catalog.binary_in(field(event, "Conditions"))


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    events = ctx.source.events(ctx.start, ctx.end, tables=["SecurityEvent"], event_ids=[5447, 5441])
    hits = [(e, b) for e in events if (b := blocked_binary(e, catalog)) is not None]
    targets = {id(e): b for e, b in hits}
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)

    findings = []
    for burst in bursts((e for e, _ in hits), gap):
        binaries = sorted({targets[id(e)] for e in burst})
        known_tool = any(field(e, "FilterName") == EDRSILENCER_FILTER for e in burst)
        confidence = 0.9 + 0.03 * min(len(binaries) - 1, 2) + (0.03 if known_tool else 0.0)
        tool = " (EDRSilencer filter name)" if known_tool else ""
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=min(confidence, 0.99),
                summary=f"WFP block filter added for {', '.join(binaries)}{tool}",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
