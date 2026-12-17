"""DD-015 Daredevil content or collection tampered: Python reference for sentinel.kql.

Control-plane events have no endpoint, so findings use the changed resource as ``host_id``
(``AZURE:<resource name>``); the case groups them per resource.

Alerts (unless the caller is in ``tamper.approved_callers``, and only on success):

* ``SentinelAudit``: a Daredevil analytics rule (name starts with ``tamper.content_prefix``)
  **deleted** (high) or **updated to disabled** (high). Updates that leave the rule enabled
  are routine and not alerts.
* ``AzureActivity``: a Daredevil data collection rule (``tamper.dcr_names``) **deleted**
  (high) or **rewritten** (medium: streams or destinations may have been dropped); a Daredevil
  watchlist **deleted** (high) or **written** (medium: entries may have been removed).
"""

from __future__ import annotations

from typing import Any, Literal

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, Severity, TelemetryEvent
from daredevil.senses.tripwire import event_evidence, field

Change = tuple[str, str, Severity, float]  # resource, what happened, severity, confidence


def _resource_name(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1]


def _enabled(state: Any) -> bool | None:
    """``properties.enabled`` from SentinelAudit's UpdatedResourceState, if present."""
    if isinstance(state, dict):
        props = state.get("properties", state)
        value = props.get("enabled") if isinstance(props, dict) else None
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.lower() == "true"
    return None


def audit_change(event: TelemetryEvent, prefix: str) -> Change | None:
    """A Daredevil analytics rule deleted or disabled, from SentinelAudit."""
    if field(event, "SentinelResourceType").lower() not in ("analytic rule", "analytics rule"):
        return None
    name = field(event, "SentinelResourceName")
    if not name.lower().startswith(prefix.lower()):
        return None
    if field(event, "Status", default="Success").lower() != "success":
        return None
    operation = field(event, "OperationName").lower()
    if "delete" in operation:
        return name, "analytics rule deleted", "high", 0.9
    props = event.fields.get("ExtendedProperties") or {}
    state = props.get("UpdatedResourceState") if isinstance(props, dict) else None
    if _enabled(state) is False:
        return name, "analytics rule disabled", "high", 0.9
    return None


Kind = Literal["dcr", "watchlist"]


def activity_change(event: TelemetryEvent, prefix: str, dcrs: set[str]) -> Change | None:
    """A Daredevil DCR or watchlist written or deleted, from AzureActivity."""
    if field(event, "ActivityStatusValue", default="Success").lower() not in (
        "success",
        "succeeded",
    ):
        return None
    operation = field(event, "OperationNameValue").upper()
    name = _resource_name(field(event, "_ResourceId", "ResourceId"))
    kind: Kind
    if "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/" in operation and name.lower() in dcrs:
        kind = "dcr"
    elif "/WATCHLISTS/" in operation and name.lower().startswith(prefix.lower()):
        kind = "watchlist"
    else:
        return None
    label = "data collection rule" if kind == "dcr" else "watchlist"
    if operation.endswith("/DELETE"):
        return name, f"{label} deleted", "high", 0.9
    if operation.endswith("/WRITE"):
        return name, f"{label} rewritten", "medium", 0.7
    return None


def caller(event: TelemetryEvent) -> str:
    props = event.fields.get("ExtendedProperties")
    from_props = props.get("CallerName", "") if isinstance(props, dict) else ""
    return field(event, "Caller") or str(from_props)


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.tamper
    approved = {c.lower() for c in cfg.approved_callers}
    dcrs = {d.lower() for d in cfg.dcr_names}
    events = ctx.source.events(ctx.start, ctx.end, tables=["SentinelAudit", "AzureActivity"])
    findings: list[Finding] = []
    for event in events:
        who = caller(event)
        if who.lower() in approved:
            continue
        change = (
            audit_change(event, cfg.content_prefix)
            if event.table == "SentinelAudit"
            else activity_change(event, cfg.content_prefix, dcrs)
        )
        if change is None:
            continue
        resource, what, severity, confidence = change
        findings.append(
            ctx.finding(
                host_id=f"AZURE:{resource}",
                first_seen=event.time,
                confidence=confidence,
                severity=severity,
                summary=f"{what}: {resource} by {who or 'unknown caller'}",
                evidence=[event_evidence(event)],
            )
        )
    return findings
