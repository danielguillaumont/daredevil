"""Rule health: for every detection, are the tables its queries read present and fresh?

A rule over a table that stopped arriving never fires and never errors: it is a silent blind
spot of its own (the idea comes from deadair, which watches SIEM rules for missing data). This
reads the table names out of each detection's KQL, asks the source when each table last had a
row, and grades the rule:

* ``dead``: none of its tables has data;
* ``degraded``: some are missing or stale (older than ``coverage.stale_hours``);
* ``ok``.

Rules that union several sources (process starts from MDE, Sysmon or 4688) still work on one of
them, which is why a partly missing set is ``degraded``, not ``dead``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from daredevil.detections.registry import Detection
from daredevil.sources import kql

KNOWN_TABLES = tuple(
    sorted(
        {
            *kql.HOST_COLUMN,
            "DeviceNetworkInfo",
            "DeviceImageLoadEvents",
            "Heartbeat",
            "SecurityAlert",
        }
    )
)
_COMMENT = re.compile(r"//.*$", re.MULTILINE)
_TABLE = re.compile(r"\b(" + "|".join(KNOWN_TABLES) + r")\b")


def tables_in(query: str) -> list[str]:
    """Known table names a KQL query reads (comments ignored)."""
    return sorted(set(_TABLE.findall(_COMMENT.sub("", query))))


def detection_tables(detection: Detection) -> list[str]:
    tables: set[str] = set()
    for name in (detection.queries.sentinel, detection.queries.defender):
        if name:
            path = detection.folder / name
            if path.is_file():
                tables.update(tables_in(path.read_text(encoding="utf-8")))
    return sorted(tables)


@dataclass(frozen=True)
class TableHealth:
    table: str
    last_seen: datetime | None
    status: str  # fresh | stale | missing


@dataclass(frozen=True)
class RuleHealth:
    detection_id: str
    name: str
    tables: tuple[str, ...]
    missing: tuple[str, ...]
    stale: tuple[str, ...]
    status: str  # ok | degraded | dead

    def to_json(self) -> dict[str, Any]:
        return {
            "detection_id": self.detection_id,
            "name": self.name,
            "status": self.status,
            "tables": list(self.tables),
            "missing": list(self.missing),
            "stale": list(self.stale),
        }


def table_health(
    last_seen: dict[str, datetime | None], end: datetime, stale_hours: int
) -> dict[str, TableHealth]:
    limit = end - timedelta(hours=stale_hours)
    out = {}
    for table, seen in last_seen.items():
        status = "missing" if seen is None else ("stale" if seen < limit else "fresh")
        out[table] = TableHealth(table, seen, status)
    return out


def rule_health(detections: list[Detection], tables: dict[str, TableHealth]) -> list[RuleHealth]:
    out = []
    for detection in detections:
        used = detection_tables(detection)
        missing = tuple(t for t in used if tables[t].status == "missing")
        stale = tuple(t for t in used if tables[t].status == "stale")
        if used and len(missing) == len(used):
            status = "dead"
        elif missing or stale:
            status = "degraded"
        else:
            status = "ok"
        out.append(RuleHealth(detection.id, detection.name, tuple(used), missing, stale, status))
    order = {"dead": 0, "degraded": 1, "ok": 2}
    return sorted(out, key=lambda r: (order[r.status], r.detection_id))
