"""DD-001 Blinded host: Python reference for sentinel.kql (BUILD_PLAN §6.2).

1. EDR silent: the EDR stream is in a heartbeat gap (as DD-002 computes it), or the last
   DeviceInfo SensorHealthState is not a healthy one.
2. Other senses (network, DNS, identity, event log) are active when the window's count is at
   least max(1, baseline p10), counting only rows attributed to the host with confidence
   >= 0.8 (stale or reused IPs don't count, ADR 0011).
3. Blinded: EDR silent and >= 2 other senses active, for >= 2 consecutive windows.
4. One finding per EDR-silence episode. Severity critical when a Tripwire or Scent finding hit
   the same host from 60 minutes before the episode until its end.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, SenseReading
from daredevil.senses import echolocation as echo
from daredevil.senses import heartbeat as hb


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.echolocation
    hcfg = ctx.settings.heartbeat
    minutes = ctx.source.window_minutes
    step = timedelta(minutes=minutes)
    lookback = ctx.start - timedelta(hours=hcfg.gap_lookback_hours)

    edr = ctx.source.readings(ctx.history_start, ctx.end, senses=["edr"])
    gap_windows: dict[str, set[datetime]] = defaultdict(set)
    for gap in hb.stream_gaps(edr, ctx.start, ctx.end, hcfg, minutes, ctx.host_groups()):
        gap_windows[gap.host_id].update(r.window_start for r in gap.windows)

    others = ctx.source.readings(ctx.history_start, ctx.end, senses=cfg.other_senses)
    by_window: dict[str, dict[datetime, list[SenseReading]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for stream in hb.annotate(others, lookback, ctx.end, hcfg).values():
        for reading in stream:
            by_window[reading.host_id][reading.window_start].append(reading)

    health = echo.sensor_health(
        ctx.source.events(ctx.history_start, ctx.end, tables=["DeviceInfo"])
    )

    findings: list[Finding] = []
    for host in ctx.source.hosts():
        hid = host.host_id
        windows = sorted(by_window[hid])
        states = echo.window_states(
            hid, windows, minutes, gap_windows[hid], health.get(hid, []), by_window[hid], cfg
        )
        for episode in echo.episodes(states, minutes):
            blinded = episode.blinded_run(cfg)
            if not blinded or blinded[0].window < ctx.start:
                continue  # not blinded, or already reported by an earlier hunt
            first, last = blinded[0].window, blinded[-1].window + step
            related = echo.related_findings(ctx.prior, hid, episode.start, last, cfg)
            active = sorted({s for state in blinded for s in state.active})
            most = max(len(state.active) for state in blinded)
            reasons = sorted({r for state in blinded for r in state.edr_reasons})
            summary = (
                f"EDR silent ({'; '.join(reasons)}) for {len(blinded) * minutes} min while "
                f"{', '.join(active)} stayed active"
            )
            if related:
                summary += f"; follows {', '.join(sorted({f.detection_id for f in related}))}"
            evidence: list[dict[str, object]] = [
                {
                    "type": "echolocation",
                    "episode_start": episode.start.isoformat(),
                    "blinded_from": first.isoformat(),
                    "blinded_until": last.isoformat(),
                    "blinded_windows": len(blinded),
                    "edr": reasons,
                    "first_window": {s.sense: s.evidence() for s in blinded[0].senses},
                }
            ]
            evidence.extend(
                {
                    "type": "related_finding",
                    "detection_id": f.detection_id,
                    "finding_id": f.finding_id,
                    "first_seen": f.first_seen.isoformat(),
                }
                for f in related
            )
            findings.append(
                ctx.finding(
                    host_id=hid,
                    first_seen=first,
                    last_seen=last,
                    confidence=echo.confidence(most, bool(related), cfg),
                    severity="critical" if related else None,
                    summary=summary,
                    evidence=evidence,
                    senses_silent=["edr"],
                    senses_active=active,
                )
            )
    return findings
