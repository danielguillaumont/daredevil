"""DD-012 Event channel or ETW provider went quiet: Python reference for sentinel.kql.

1. Count events per host and *channel* (Security, System, PowerShell Operational, Defender
   Operational, Sysmon Operational, ...) per 15-minute window, zero-filled.
2. Baseline and gap exactly as DD-002 (same-slot p10, ``count < max(p10 * 0.25, 1)``,
   ``p10 >= 4``, two consecutive windows), but per channel instead of per sense.
3. Report the gap only if at least two *other* channels on the same host kept logging in
   every gap window. A host that went quiet everywhere is asleep or offline; one channel going
   to zero while the rest carry on is a disabled channel or a blinded ETW provider.
"""

from __future__ import annotations

from datetime import datetime

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses import heartbeat as hb


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.heartbeat
    readings = ctx.source.readings(
        ctx.history_start, ctx.end, senses=["eventlog", "sysmon"], by_channel=True
    )
    gaps = hb.stream_gaps(
        readings, ctx.start, ctx.end, cfg, ctx.source.window_minutes, ctx.host_groups()
    )
    live: dict[tuple[str, datetime], set[str]] = {}
    for r in readings:
        if r.event_count > 0 and r.channel:
            live.setdefault((r.host_id, r.window_start), set()).add(r.channel)

    findings: list[Finding] = []
    for gap in gaps:
        if gap.start < ctx.start or gap.channel is None:
            continue
        others = [
            live.get((gap.host_id, w.window_start), set()) - {gap.channel} for w in gap.windows
        ]
        if min(len(o) for o in others) < cfg.min_other_channels:
            continue  # the host went quiet everywhere: asleep, rebooting or offline
        still = sorted(set().union(*others))
        minutes = len(gap.windows) * ctx.source.window_minutes
        findings.append(
            ctx.finding(
                host_id=gap.host_id,
                first_seen=gap.start,
                last_seen=gap.end,
                confidence=min(0.6 + 0.05 * (len(gap.windows) - cfg.min_windows), 0.9),
                summary=(
                    f"{gap.channel} silent for {minutes} min ({gap.observed} events vs "
                    f"~{gap.expected:.0f} expected) while {len(still)} other channel(s) kept "
                    f"logging"
                ),
                evidence=[gap.evidence(), {"type": "channels_active", "channels": still}],
                senses_silent=[f"{gap.sense}:{gap.channel}"],
                senses_active=[gap.sense],
            )
        )
    return findings
