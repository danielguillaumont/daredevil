"""DD-031 Machine-speed blinding: Python reference for sentinel.kql.

An intruder blinding a host by hand takes minutes between moves: look, decide, type. Scripted
and agent-driven intrusions (Anthropic's November 2025 report on an AI-orchestrated espionage
campaign described thousands of requests, often several per second) move at machine tempo. One
blinding move can be an admin; several different ones inside two minutes is a tool.

1. Take the Tripwire and Scent findings this hunt already raised (they run first): each is one
   *move*, a distinct blinding control touched (Defender settings, exclusions, logs, audit
   policy, services, drivers, WFP filters...).
2. Per host, slide a ``correlation.machine_speed_seconds`` (120) window over their first-seen
   times and count distinct detection IDs.
3. ``correlation.machine_speed_min_moves`` (3) distinct moves inside one window is a finding.

Heartbeat and Echolocation findings are not moves: they are the silence after them.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding

MOVE_MODULES = ("tripwire", "scent")


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.correlation
    window = timedelta(seconds=cfg.machine_speed_seconds)
    moves: dict[str, list[Finding]] = defaultdict(list)
    for f in ctx.prior:
        if f.module in MOVE_MODULES and f.detection_id != ctx.detection.id:
            moves[f.host_id].append(f)
    findings: list[Finding] = []
    for host, found in sorted(moves.items()):
        found.sort(key=lambda f: f.first_seen)
        i = 0
        while i < len(found):
            # The longest run of moves starting at found[i] that fits in the window.
            run = [f for f in found[i:] if f.first_seen - found[i].first_seen <= window]
            ids = sorted({f.detection_id for f in run})
            if len(ids) < cfg.machine_speed_min_moves:
                i += 1
                continue
            seconds = (run[-1].first_seen - run[0].first_seen).total_seconds()
            findings.append(
                ctx.finding(
                    host_id=host,
                    first_seen=run[0].first_seen,
                    last_seen=run[-1].first_seen,
                    confidence=min(0.8 + 0.05 * (len(ids) - cfg.machine_speed_min_moves), 0.95),
                    summary=(
                        f"{len(ids)} different blinding moves in {seconds:.0f} s "
                        f"({', '.join(ids)}): machine tempo, a script or an agent, not a person"
                    ),
                    evidence=[
                        {
                            "type": "blinding_move",
                            "detection_id": f.detection_id,
                            "time": f.first_seen.isoformat(),
                            "summary": f.summary,
                        }
                        for f in run
                    ],
                    attack=sorted({t for f in run for t in f.attack}),
                )
            )
            i += len(run)  # one finding per burst
    return findings
