"""DD-029 Healthy but unheard: Python reference for sentinel.kql.

The Defender portal decides a sensor is healthy from the sensor's own reports
(``DeviceInfo.SensorHealthState``). The events the SOC hunts on are a different stream. When the
second goes quiet while the first keeps saying *Active*, the sensor is alive enough to report
itself and nothing else: a filter on its telemetry, a frozen pipeline, or a deliberate lie.

1. Find EDR heartbeat gaps exactly as DD-002 does (``heartbeat.stream_gaps`` on the ``edr``
   sense).
2. Keep a gap when the host reported a healthy ``SensorHealthState`` at least
   ``contradictions.unheard_min_health_reports`` times *during* it.

A healthy report during the gap also proves the host is on, so a sleeping laptop never matches.
"""

from __future__ import annotations

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses import heartbeat as hb
from daredevil.senses.echolocation import sensor_health


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.heartbeat
    healthy = {s.lower() for s in ctx.settings.echolocation.healthy_sensor_states}
    need = ctx.settings.contradictions.unheard_min_health_reports
    readings = ctx.source.readings(ctx.history_start, ctx.end, senses=["edr"])
    gaps = hb.stream_gaps(
        readings, ctx.start, ctx.end, cfg, ctx.source.window_minutes, ctx.host_groups()
    )
    if not gaps:
        return []
    reports = sensor_health(
        ctx.source.events(min(g.start for g in gaps), ctx.end, tables=["DeviceInfo"])
    )
    findings: list[Finding] = []
    for gap in gaps:
        if gap.start < ctx.start:
            continue
        inside = [
            (t, state)
            for t, state in reports.get(gap.host_id, [])
            if gap.start <= t < gap.end and state.lower() in healthy
        ]
        if len(inside) < need:
            continue
        minutes = len(gap.windows) * ctx.source.window_minutes
        findings.append(
            ctx.finding(
                host_id=gap.host_id,
                first_seen=gap.start,
                last_seen=gap.end,
                confidence=min(0.75 + 0.05 * (len(inside) - need), 0.9),
                summary=(
                    f"EDR telemetry silent for {minutes} min ({gap.observed} events vs "
                    f"~{gap.expected:.0f} expected) while the sensor reported itself "
                    f"{inside[-1][1]} {len(inside)} time(s): the portal says healthy, the SOC "
                    "hears nothing"
                ),
                evidence=[
                    gap.evidence(),
                    {
                        "type": "sensor_health",
                        "reports": [{"time": t.isoformat(), "state": s} for t, s in inside[:10]],
                    },
                ],
                senses_silent=["edr"],
                senses_active=["edr:DeviceInfo"],
            )
        )
    return findings
