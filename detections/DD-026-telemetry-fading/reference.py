"""DD-026 Telemetry fading (slow poisoning): Python reference for sentinel.kql.

A gap detector compares each window with the week before it. Walk a sensor down slowly (widen
a filter, drop an event type, throttle a forwarder a little more each day) and that week walks
down with it: no window ever looks like a gap. This detection steps back:

1. Total each host-local sense (EDR, event log, Sysmon) per day, counting back from the end of
   the hunt, over ``heartbeat.long_horizon_days`` (28).
2. Compare the median day of the last ``fade_recent_days`` (7) with the median day of the 21
   before. Fading means recent < ``fade_ratio`` (0.5) x before, on a stream that had at least
   ``fade_min_daily_events`` per day and at least 14 days of reference.
3. Report it only if another sense on the same host held at least ``fade_other_ratio`` (0.8)
   of its own volume: a host whose user went on holiday winds down on every sense at once.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import SENSES, Finding
from daredevil.senses.heartbeat import percentile

MIN_REFERENCE_DAYS = 14


def daily(ctx: DetectionContext) -> dict[tuple[str, str], dict[int, int]]:
    """(host, sense) -> {days back from the end: events}. Day 0 is the last 24 hours."""
    cfg = ctx.settings.heartbeat
    start = ctx.end - timedelta(days=cfg.long_horizon_days)
    totals: dict[tuple[str, str], dict[int, int]] = defaultdict(lambda: defaultdict(int))
    for r in ctx.source.readings(start, ctx.end, senses=SENSES):
        back = int((ctx.end - r.window_start - timedelta(seconds=1)).total_seconds() // 86400)
        totals[(r.host_id, r.sense)][back] += r.event_count
    return totals


def ratios(
    totals: dict[tuple[str, str], dict[int, int]], recent_days: int, min_daily: float
) -> dict[tuple[str, str], tuple[float, float, float]]:
    """(host, sense) -> (ratio, recent median, reference median) for streams that can be judged."""
    out = {}
    for key, days in totals.items():
        recent = [float(v) for d, v in days.items() if d < recent_days]
        before = [float(v) for d, v in days.items() if d >= recent_days]
        if len(recent) < recent_days or len(before) < MIN_REFERENCE_DAYS:
            continue
        ref = percentile(before, 50)
        if ref < min_daily:
            continue
        now = percentile(recent, 50)
        out[key] = (now / ref, now, ref)
    return out


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.heartbeat
    if cfg.long_horizon_days <= cfg.fade_recent_days:
        return []
    judged = ratios(daily(ctx), cfg.fade_recent_days, cfg.fade_min_daily_events)
    findings: list[Finding] = []
    for (host, sense), (ratio, now, ref) in sorted(judged.items()):
        if sense not in cfg.senses or ratio >= cfg.fade_ratio:
            continue
        held = sorted(
            s for (h, s), (r, _, _) in judged.items()
            if h == host and s != sense and r >= cfg.fade_other_ratio
        )  # fmt: skip
        if not held:
            continue  # every sense wound down together: an idle host, not a fading sensor
        depth = 1 - ratio / cfg.fade_ratio  # 0 at the threshold, 1 at zero
        findings.append(
            ctx.finding(
                host_id=host,
                first_seen=ctx.start,
                last_seen=ctx.end,
                confidence=min(0.55 + 0.35 * depth + 0.02 * len(held), 0.9),
                summary=(
                    f"{sense} fell to {ratio:.0%} of its earlier volume: median {now:.0f} "
                    f"events/day over the last {cfg.fade_recent_days} days vs {ref:.0f} over the "
                    f"{cfg.long_horizon_days - cfg.fade_recent_days} before, while "
                    f"{', '.join(held)} held"
                ),
                evidence=[
                    {
                        "type": "telemetry_fading",
                        "sense": sense,
                        "ratio": round(ratio, 3),
                        "recent_daily_median": round(now, 1),
                        "reference_daily_median": round(ref, 1),
                        "senses_held": held,
                    }
                ],
                senses_silent=[sense],
                senses_active=held,
            )
        )
    return findings
