"""DD-027 Canary unseen by the EDR (selective blinding): Python reference for sentinel.kql.

The canary (``deploy/canary``) is a scheduled task that starts ``cmd.exe`` every
``contradictions.canary_interval_minutes`` with ``<marker>-<yyyyMMddHHmm>`` in its command line.
Every process-start sense should see every beat: MDE (``DeviceProcessEvents``), Sysmon 1 and
Security 4688.

1. Collect beats per host from each sense (the token is the beat's identity).
2. A beat is *missed* when Sysmon or Security saw it, the EDR did not, and it is older than
   ``canary_tolerance_minutes`` (the EDR's copy may still be arriving).
3. ``canary_min_missed`` missed beats in a row is a finding: the EDR is up for everything else
   but blind to this host's process starts, which is what an exclusion, a bind-link redirect
   or a tampered sensor configuration looks like.

A beat no sense saw is not missed: the host is off or the task didn't run, and silence
everywhere is DD-001's question, not this one.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from daredevil.detections.context import DetectionContext
from daredevil.models import Finding, TelemetryEvent
from daredevil.senses.process import PROCESS_TABLES, as_process_start

EDR_TABLE = "DeviceProcessEvents"


def beat_pattern(marker: str) -> re.Pattern[str]:
    return re.compile(rf"\b{re.escape(marker)}-(?P<beat>\d{{12}})\b")


def beats(
    events: list[TelemetryEvent], marker: str
) -> dict[str, dict[str, tuple[TelemetryEvent, set[str]]]]:
    """host -> beat token -> (first event, tables that saw it)."""
    pattern = beat_pattern(marker)
    out: dict[str, dict[str, tuple[TelemetryEvent, set[str]]]] = defaultdict(dict)
    for event in sorted(events, key=lambda e: e.time):
        start = as_process_start(event)
        if start is None:
            continue
        match = pattern.search(start.command_line)
        if match is None:
            continue
        _, seen = out[event.host_id].setdefault(match["beat"], (event, set()))
        seen.add(event.table)
    return out


def detect(ctx: DetectionContext) -> list[Finding]:
    cfg = ctx.settings.contradictions
    tolerance = timedelta(minutes=cfg.canary_tolerance_minutes)
    events = ctx.source.events(ctx.start, ctx.end, tables=sorted(PROCESS_TABLES))
    findings: list[Finding] = []
    for host, by_beat in sorted(beats(events, cfg.canary_marker).items()):
        run: list[tuple[TelemetryEvent, set[str]]] = []
        runs: list[list[tuple[TelemetryEvent, set[str]]]] = []
        for token in sorted(by_beat):
            event, seen = by_beat[token]
            if event.time > ctx.end - tolerance:
                break  # too recent to judge
            if EDR_TABLE in seen:
                runs.append(run)
                run = []
            else:
                run.append((event, seen))  # only non-EDR senses saw it
        runs.append(run)
        for missed in (r for r in runs if len(r) >= cfg.canary_min_missed):
            witnesses = sorted({t for _, seen in missed for t in seen})
            findings.append(
                ctx.finding(
                    host_id=host,
                    first_seen=missed[0][0].time,
                    last_seen=missed[-1][0].time,
                    confidence=min(
                        0.7 + 0.05 * (len(missed) - cfg.canary_min_missed) + 0.05 * len(witnesses),
                        0.95,
                    ),
                    summary=(
                        f"{len(missed)} canary beats in a row seen by {', '.join(witnesses)} "
                        "but not by the EDR (DeviceProcessEvents): the sensor is up but blind "
                        "to this host's process starts"
                    ),
                    evidence=[
                        {
                            "type": "canary_beat",
                            "time": e.time.isoformat(),
                            "seen_by": sorted(seen),
                            "missing_from": EDR_TABLE,
                        }
                        for e, seen in missed[:10]
                    ],
                    senses_silent=["edr"],
                    senses_active=sorted(
                        {"sysmon" if t == "Event" else "eventlog" for t in witnesses}
                    ),
                )
            )
    return findings
