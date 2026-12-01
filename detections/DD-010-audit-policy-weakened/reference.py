"""DD-010 Audit policy weakened: Python reference for sentinel.kql.

Security 4719 "System audit policy was changed" where ``AuditPolicyChanges`` removes success
(``%%8448``) or failure (``%%8450``) auditing from a subcategory. Subcategories listed in
``tripwire.audit_tuning_subcategories`` (noisy ones such as Filtering Platform Connection) are
tuning, not weakening, and are ignored. Hits on one host within ``burst_minutes`` become one
finding.
"""

from __future__ import annotations

from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.tripwire import bursts, event_evidence, field

# VERIFY-IN-LAB: message-table codes as they reach SecurityEvent (Learn 4719 page).
REMOVED = {"%%8448": "success", "%%8450": "failure"}


def removed_auditing(event: TelemetryEvent, tuning: set[str]) -> tuple[str, list[str]] | None:
    """(subcategory, ["success", "failure"]) removed by a 4719, else None."""
    if event.table != "SecurityEvent" or event.event_id != 4719:
        return None
    guid = field(event, "SubcategoryGuid").strip().upper()
    if guid and guid in tuning:
        return None
    changes = field(event, "AuditPolicyChanges")
    removed = [label for code, label in REMOVED.items() if code in changes]
    if not removed:
        return None
    return field(event, "Subcategory", "SubcategoryId") or guid or "unknown subcategory", removed


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.tripwire
    tuning = {g.strip().upper() for g in cfg.audit_tuning_subcategories}
    events = ctx.source.events(ctx.start, ctx.end, tables=["SecurityEvent"], event_ids=[4719])
    hits = [(e, r) for e in events if (r := removed_auditing(e, tuning)) is not None]
    labels = {id(e): r for e, r in hits}

    findings = []
    for burst in bursts((e for e, _ in hits), timedelta(minutes=cfg.burst_minutes)):
        parts = [labels[id(e)] for e in burst]
        names = sorted({sub for sub, _ in parts})
        what = "; ".join(f"{sub} ({'/'.join(kinds)})" for sub, kinds in parts)
        findings.append(
            ctx.finding(
                host_id=burst[0].host_id,
                first_seen=burst[0].time,
                last_seen=burst[-1].time,
                confidence=min(0.85 + 0.05 * (len(names) - 1), 0.95),
                summary=f"Audit policy weakened: auditing removed for {what}",
                evidence=[event_evidence(e) for e in burst],
            )
        )
    return findings
