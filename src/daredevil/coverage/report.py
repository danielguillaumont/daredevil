"""Per-host coverage: for every expected or seen host, what each sense saw of it.

Statuses, worst first:

* ``never_seen``: in the inventory, no sense saw it at all. Either the inventory is stale or
  the host is somewhere Daredevil can't see (off network, never onboarded anywhere).
* ``no_edr``: other senses saw it, the EDR never did. DD-030's case: a host with no sensor is
  invisible to every other detection, because it has no baseline.
* ``partial``: the EDR sees it, but a host-local sense (``coverage.host_local_senses``) never
  reported: event log or Sysmon collection is missing there.
* ``covered``.

``in_inventory`` is False for a host the senses saw that the inventory doesn't list (when an
inventory was given): unmanaged, or the inventory is behind.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from daredevil.config import Settings
from daredevil.coverage.inventory import ExpectedHost
from daredevil.models import SENSES
from daredevil.sources.base import TelemetrySource

STATUS_ORDER = {"never_seen": 0, "no_edr": 1, "partial": 2, "covered": 3}


@dataclass
class SenseSeen:
    events: int = 0
    windows: int = 0
    last_seen: datetime | None = None


@dataclass
class HostCoverage:
    host_id: str
    in_inventory: bool | None  # None: no inventory given
    senses: dict[str, SenseSeen] = field(default_factory=dict)
    status: str = "covered"
    missing: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "status": self.status,
            "in_inventory": self.in_inventory,
            "missing": self.missing,
            "senses": {
                s: {
                    "events": v.events,
                    "windows": v.windows,
                    "last_seen": v.last_seen.isoformat() if v.last_seen else None,
                }
                for s, v in self.senses.items()
            },
        }


def classify(senses: dict[str, SenseSeen], host_local: list[str]) -> tuple[str, list[str]]:
    seen = {s for s, v in senses.items() if v.events > 0}
    if not seen:
        return "never_seen", list(SENSES)
    if "edr" not in seen:
        return "no_edr", ["edr", *(s for s in host_local if s != "edr" and s not in seen)]
    missing = [s for s in host_local if s not in seen]
    return ("partial" if missing else "covered"), missing


def host_coverage(
    source: TelemetrySource,
    settings: Settings,
    start: datetime,
    end: datetime,
    inventory: list[ExpectedHost],
) -> list[HostCoverage]:
    step = timedelta(minutes=source.window_minutes)
    seen: dict[str, dict[str, SenseSeen]] = defaultdict(lambda: {s: SenseSeen() for s in SENSES})
    for reading in source.readings(start, end):
        if reading.event_count <= 0:
            continue
        cell = seen[reading.host_id][reading.sense]
        cell.events += reading.event_count
        cell.windows += 1
        last = reading.window_start + step
        cell.last_seen = max(cell.last_seen or last, last)
    expected = {h.host_id for h in inventory}
    # A known or expected host with no readings still gets a row: that is the point.
    for host_id in {h.host_id for h in source.hosts()} | expected:
        seen.setdefault(host_id, {s: SenseSeen() for s in SENSES})
    out = []
    for host_id, senses in sorted(seen.items()):
        status, missing = classify(senses, list(settings.coverage.host_local_senses))
        out.append(
            HostCoverage(
                host_id=host_id,
                in_inventory=(host_id in expected) if inventory else None,
                senses=senses,
                status=status,
                missing=missing,
            )
        )
    return sorted(out, key=lambda c: (STATUS_ORDER[c.status], c.host_id))


@dataclass
class CoverageReport:
    """Everything `daredevil coverage` prints: hosts, tables, rules, and the blind spots."""

    source: str
    simulated: bool
    start: datetime
    end: datetime
    inventory: str | None
    hosts: list[HostCoverage]
    tables: dict[str, Any]  # table -> TableHealth
    rules: list[Any]  # RuleHealth

    def blind_spots(self) -> list[str]:
        """One plain line per problem, worst first."""
        lines = []
        for h in self.hosts:
            if h.status == "never_seen":
                lines.append(f"{h.host_id}: in the inventory, seen by no sense (stale inventory?)")
            elif h.status == "no_edr":
                lines.append(f"{h.host_id}: never reported by the EDR (DD-030)")
            elif h.status == "partial":
                lines.append(f"{h.host_id}: no {', '.join(h.missing)} telemetry")
            if h.in_inventory is False:
                lines.append(f"{h.host_id}: seen but not in the inventory")
        for name, t in sorted(self.tables.items()):
            if t.status != "fresh":
                rules = sorted(r.detection_id for r in self.rules if name in r.tables)
                if rules:
                    lines.append(f"table {name}: {t.status} (used by {', '.join(rules)})")
        lines += [
            f"rule {r.detection_id}: dead, none of {', '.join(r.tables)} has data"
            for r in self.rules
            if r.status == "dead"
        ]
        return lines

    def to_json(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "simulated": self.simulated,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "inventory": self.inventory,
            "hosts": [h.to_json() for h in self.hosts],
            "tables": {
                n: {
                    "status": t.status,
                    "last_seen": t.last_seen.isoformat() if t.last_seen else None,
                }
                for n, t in sorted(self.tables.items())
            },
            "rules": [r.to_json() for r in self.rules],
            "blind_spots": self.blind_spots(),
        }

    def to_markdown(self) -> str:
        label = " (SIMULATED: fixture data)" if self.simulated else ""
        out = [
            f"# Daredevil coverage{label}",
            "",
            f"Source `{self.source}`, {self.start:%Y-%m-%d %H:%M} to {self.end:%Y-%m-%d %H:%M} "
            f"UTC. Inventory: {self.inventory or 'none (only hosts the senses know)'}.",
            "",
            "## Blind spots",
            "",
            *([f"- {line}" for line in self.blind_spots()] or ["None found."]),
            "",
            "## Hosts",
            "",
            "| Host | Status | " + " | ".join(SENSES) + " |",
            "|---|---|" + "---|" * len(SENSES),
        ]
        for h in self.hosts:
            cells = [str(h.senses[s].events) if h.senses[s].events else "—" for s in SENSES]
            out.append(f"| {h.host_id} | {h.status} | " + " | ".join(cells) + " |")
        out += ["", "## Rule health", "", "| Rule | Status | Missing | Stale |"]
        out.append("|---|---|---|---|")
        for r in self.rules:
            out.append(
                f"| {r.detection_id} | {r.status} | {', '.join(r.missing) or '—'} "
                f"| {', '.join(r.stale) or '—'} |"
            )
        return "\n".join(out) + "\n"


def build_report(
    source: TelemetrySource,
    settings: Settings,
    detections: list[Any],
    start: datetime,
    end: datetime,
    inventory: list[ExpectedHost],
    inventory_name: str | None,
) -> CoverageReport:
    from daredevil.coverage.health import (
        KNOWN_TABLES,
        detection_tables,
        rule_health,
        table_health,
    )

    used = sorted({t for d in detections for t in detection_tables(d)} & set(KNOWN_TABLES))
    freshness = getattr(source, "table_freshness", None)
    last_seen: dict[str, datetime | None] = (
        freshness(used, start, end) if callable(freshness) else dict.fromkeys(used)
    )
    tables = table_health(last_seen, end, settings.coverage.stale_hours)
    return CoverageReport(
        source=source.name,
        simulated=source.simulated,
        start=start,
        end=end,
        inventory=inventory_name,
        hosts=host_coverage(source, settings, start, end, inventory),
        tables=tables,
        rules=rule_health(detections, tables),
    )
