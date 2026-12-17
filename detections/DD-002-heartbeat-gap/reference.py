"""DD-002 Per-source heartbeat gap: Python reference for sentinel.kql.

1. Count events per host, sense and 15-minute window (zero-filled).
2. Baseline each window on the previous 7 days in the same slot (weekday/weekend x hour),
   falling back to all hours when the slot is thin (``senses.heartbeat.baseline``).
3. A window is low when count < max(p10 * 0.25, 1) and p10 >= 4 (dense enough to judge).
4. Two or more consecutive low windows on EDR, event log or Sysmon is a gap.
5. Report it only if another host-local sense kept reporting in every gap window. If they all
   went quiet together the host is asleep or offline, which is not this detection.
"""

from __future__ import annotations

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses import heartbeat as hb


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.heartbeat
    readings = ctx.source.readings(ctx.history_start, ctx.end, senses=cfg.senses)
    gaps = hb.stream_gaps(
        readings, ctx.start, ctx.end, cfg, ctx.source.window_minutes, ctx.host_groups()
    )
    by_window = hb.index_by_window(readings)

    findings: list[Finding] = []
    for gap in gaps:
        if gap.start < ctx.start:
            continue  # started before this hunt; reported by the previous run
        others = [
            hb.active_senses(by_window[(gap.host_id, w.window_start)], exclude=gap.sense)
            for w in gap.windows
        ]
        if min(len(o) for o in others) < cfg.min_other_active:
            continue  # the whole host went quiet: asleep, rebooting or offline
        active = sorted(set().union(*others))
        minutes = len(gap.windows) * ctx.source.window_minutes
        confidence = 0.55 + 0.05 * (len(gap.windows) - cfg.min_windows) + 0.05 * len(active)
        findings.append(
            ctx.finding(
                host_id=gap.host_id,
                first_seen=gap.start,
                last_seen=gap.end,
                confidence=min(confidence, 0.9),
                summary=(
                    f"{gap.stream} silent for {minutes} min ({gap.observed} events vs "
                    f"~{gap.expected:.0f} expected) while {', '.join(active)} kept reporting"
                ),
                evidence=[gap.evidence()],
                senses_silent=[gap.sense],
                senses_active=active,
            )
        )
    return findings
