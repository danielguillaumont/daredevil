"""The least-privilege role covers every table Daredevil queries, and nothing writes."""

from __future__ import annotations

import json
import re

from daredevil.config import project_root
from daredevil.sources import kql

ROLE = project_root() / "deploy" / "roles" / "daredevil-reader.json"
PREFIX = "Microsoft.OperationalInsights/workspaces/query/"


def _tables_in_code() -> set[str]:
    tables = set(kql.HOST_COLUMN) | set(kql.TABLE_PROBES) | {"DeviceNetworkInfo", "Heartbeat"}
    for path in (project_root() / "detections").glob("DD-*/reference.py"):
        for group in re.findall(r"tables=\[([^\]]*)\]", path.read_text(encoding="utf-8")):
            tables.update(re.findall(r'"([A-Za-z]+)"', group))
    return tables


def test_role_reads_every_table_daredevil_queries() -> None:
    role = json.loads(ROLE.read_text(encoding="utf-8"))
    readable = {a[len(PREFIX) : -len("/read")] for a in role["Actions"] if a.startswith(PREFIX)}
    missing = _tables_in_code() - readable
    assert not missing, f"add to deploy/roles/daredevil-reader.json: {sorted(missing)}"


def test_role_is_read_only() -> None:
    role = json.loads(ROLE.read_text(encoding="utf-8"))
    assert all(a.endswith("/read") for a in role["Actions"]), role["Actions"]
    assert role["DataActions"] == []
    assert role["IsCustom"] is True
