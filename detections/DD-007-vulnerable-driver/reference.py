"""DD-007 Vulnerable or known-killer driver loaded: Python reference for sentinel.kql.

1. Driver loads from Sysmon 6 (``Hashes`` SHA256) and MDE ``DeviceEvents`` ``DriverLoad``
   (``SHA256``).
2. Look the file SHA256 up in the Scent driver intelligence: LOLDrivers (vulnerable and
   malicious drivers), tagged when Microsoft's driver blocklist has the same Authenticode hash,
   plus lab test blocklists.
3. One finding per host and driver hash; Sysmon and MDE reports of the same load within
   ``scent.dedupe_minutes`` are merged into its evidence.
4. Severity high; critical for drivers LOLDrivers classes as malicious (EDR killers, rootkits).
   Name-only matches never alert: names are trivial to change and legitimate drivers share them.
"""

from __future__ import annotations

from datetime import timedelta
from functools import cache
from pathlib import Path

from daredevil.config import resolve_path
from daredevil.detections.context import DetectionContext
from daredevil.models import Finding
from daredevil.senses import scent


@cache
def _intel(paths: tuple[Path, ...], stamps: tuple[float, ...]) -> scent.DriverIntel:
    return scent.load_intel(paths)


def intel_for(ctx: DetectionContext) -> scent.DriverIntel:
    paths = tuple(resolve_path(p, "") for p in ctx.settings.scent.drivers_files)
    stamps = tuple(p.stat().st_mtime if p.is_file() else 0.0 for p in paths)
    return _intel(paths, stamps)


def detect(ctx: DetectionContext) -> list[Finding]:
    intel = intel_for(ctx)
    window = timedelta(minutes=ctx.settings.scent.dedupe_minutes)
    events = ctx.source.events(ctx.start, ctx.end, tables=["Event"], event_ids=[6])
    events += [
        e
        for e in ctx.source.events(ctx.start, ctx.end, tables=["DeviceEvents"])
        if e.fields.get("ActionType") == "DriverLoad"
    ]
    hits: dict[tuple[str, str], list[scent.DriverLoad]] = {}
    for load in scent.driver_loads(events):
        entry = intel.lookup(load.sha256)
        if entry is None or load.sha256 is None:
            continue
        group = hits.setdefault((load.host_id, load.sha256), [])
        if group and load.time - group[-1].time > window:
            continue  # a later reload of the same driver: the first finding covers it
        group.append(load)

    findings: list[Finding] = []
    for (host_id, sha), loads in hits.items():
        entry = intel.lookup(sha)
        assert entry is not None
        first = loads[0]
        lists = [entry.source] + (["microsoft-driver-blocklist"] if entry.ms_blocklist else [])
        malicious = entry.category == "malicious"
        summary = (
            f"{first.name or entry.name} loaded ({first.table}); SHA256 {sha[:12]}... is a "
            f"{'known malicious' if malicious else entry.category} driver"
            f" on {', '.join(lists)}"
        )
        if entry.category == "test":
            summary += " (Kingpin test blocklist: benign lab driver)"
        findings.append(
            ctx.finding(
                host_id=host_id,
                first_seen=first.time,
                last_seen=loads[-1].time,
                confidence=0.95 if entry.category != "test" else 0.9,
                severity="critical" if malicious else None,
                summary=summary,
                evidence=[
                    {
                        "type": "driver_load",
                        "time": load.time.isoformat(),
                        "table": load.table,
                        "path": load.path,
                        "sha256": sha,
                        "signature": load.signature,
                    }
                    for load in loads
                ]
                + [
                    {
                        "type": "driver_intel",
                        "name": entry.name,
                        "category": entry.category,
                        "source": entry.source,
                        "ms_blocklist": entry.ms_blocklist,
                        "loldrivers": (
                            f"https://www.loldrivers.io/drivers/{entry.loldrivers_id}/"
                            if entry.loldrivers_id
                            else None
                        ),
                    }
                ],
            )
        )
    return sorted(findings, key=lambda f: f.first_seen)
