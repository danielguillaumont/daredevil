"""DD-019 Unapproved security agent appeared: reference for the KQL.

A binary or service of a product in ``security_products.yaml`` whose id is **not** in
``blinding.approved_products`` shows up on a host:

* a process start of one of the product's binaries (0.8);
* System 7045, a service installed whose name or image path belongs to the product (0.8);
* both on the same host within the burst gap (0.9).

"Bring your own EDR" (Akamai, 2026) installs a second, attacker-controlled security agent:
signed, trusted by allow-lists, and able to block or uninstall the real one.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.products import Catalog, load_catalog
from daredevil.senses.process import PROCESS_TABLES, as_process_start
from daredevil.senses.tripwire import bursts, event_evidence, field

SYSTEM = "System"


def unapproved(
    event: TelemetryEvent, catalog: Catalog, approved: set[str]
) -> tuple[str, str] | None:
    """(product name, how) when the event shows an unapproved security product, else None."""
    binaries = catalog.binaries()
    start = as_process_start(event)
    if start is not None:
        product = binaries.get(start.name)
        if product is not None and product.id not in approved:
            return product.name, f"process {start.name}"
        return None
    if event.table == "Event" and event.channel == SYSTEM and event.event_id == 7045:
        service = field(event, "ServiceName", "param1")
        image = field(event, "ImagePath", "param2")
        for product in catalog.products:
            if product.id in approved:
                continue
            names = {s.lower() for s in (*product.services, *product.drivers)}
            binary = catalog.binary_in(image)
            if service.lower() in names or (binary and binaries[binary].id == product.id):
                return product.name, f"service {service} installed"
    return None


def detect(ctx: DetectionContext) -> list[Finding]:
    catalog = load_catalog(ctx.settings)
    approved = {a.lower() for a in ctx.settings.blinding.approved_products}
    tables = sorted({*PROCESS_TABLES, "Event"})
    events = ctx.source.events(ctx.start, ctx.end, tables=tables)
    hits = [(e, u) for e in events if (u := unapproved(e, catalog, approved)) is not None]
    labels = {id(e): u for e, u in hits}
    findings: list[Finding] = []
    gap = timedelta(minutes=ctx.settings.tripwire.burst_minutes)
    for burst in bursts((e for e, _ in hits), gap):
        what = [labels[id(e)] for e in burst]
        products = sorted({p for p, _ in what})
        kinds = {"service" if how.startswith("service") else "process" for _, how in what}
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=0.9 if len(kinds) > 1 else 0.8,
                summary=f"Unapproved security product {', '.join(products)} appeared ("
                + "; ".join(sorted({how for _, how in what}))
                + "); a second agent can block or remove the approved one",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
