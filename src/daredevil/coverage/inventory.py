"""Expected hosts: the inventory Daredevil compares what it sees against.

A host that was never onboarded has no telemetry and therefore no baseline: every other
detection is blind to it. The inventory is what makes that absence visible (DD-030).

Two formats:

* **CSV** with a header. The host column is the first of ``host``, ``host_id``, ``hostname``,
  ``name``, ``displayName``, ``deviceName``, ``computer``, ``computerName`` (any case).
  Optional ``owner``, ``group`` and ``os``/``operatingSystem`` columns are kept.
* **JSON**: an Entra ID device export (Graph ``/devices``: ``{"value": [...]}`` or a list) with
  ``displayName``; devices with ``accountEnabled: false`` are not expected. A plain list of
  names also works.

Names are normalised like every other host key (upper-case short name).
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from daredevil.config import Settings, resolve_path
from daredevil.sources.hostmap import short_host

HOST_COLUMNS = (
    "host", "host_id", "hostname", "name", "displayname", "devicename", "computer", "computername",
)  # fmt: skip
OS_COLUMNS = ("os", "operatingsystem")


class InventoryError(ValueError):
    """The inventory file can't be read."""


class ExpectedHost(BaseModel):
    """One host the inventory says should be reporting."""

    model_config = ConfigDict(frozen=True)

    host_id: str
    name: str
    owner: str | None = None
    group: str | None = None
    os: str | None = None


def _pick(row: dict[str, Any], names: tuple[str, ...]) -> str | None:
    lowered = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    for name in names:
        value = lowered.get(name)
        if value not in (None, ""):
            return str(value).strip()
    return None


def _host(row: dict[str, Any]) -> ExpectedHost | None:
    name = _pick(row, HOST_COLUMNS)
    if not name or row.get("accountEnabled") is False:
        return None
    return ExpectedHost(
        host_id=short_host(name),
        name=name,
        owner=_pick(row, ("owner",)),
        group=_pick(row, ("group",)),
        os=_pick(row, OS_COLUMNS),
    )


def parse_csv(text: str) -> list[ExpectedHost]:
    reader = csv.DictReader(text.splitlines())
    fields = {f.strip().lower() for f in reader.fieldnames or []}
    if not fields & set(HOST_COLUMNS):
        raise InventoryError(f"no host column; expected one of: {', '.join(HOST_COLUMNS)}")
    return [h for h in (_host(r) for r in reader) if h is not None]


def parse_json(text: str) -> list[ExpectedHost]:
    data = json.loads(text)
    rows = data.get("value", []) if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise InventoryError("expected a list of devices or a Graph {'value': [...]} export")
    out = []
    for row in rows:
        host = _host({"name": row}) if isinstance(row, str) else _host(row)
        if host is not None:
            out.append(host)
    return out


def load_inventory(path: Path) -> list[ExpectedHost]:
    """Expected hosts from ``path``, de-duplicated by host ID (first row wins)."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InventoryError(f"can't read inventory {path}: {exc}") from exc
    try:
        hosts = parse_json(text) if path.suffix.lower() == ".json" else parse_csv(text)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"inventory {path} is not valid JSON: {exc}") from exc
    seen: dict[str, ExpectedHost] = {}
    for host in hosts:
        seen.setdefault(host.host_id, host)
    return list(seen.values())


def inventory_path(settings: Settings, source: object) -> Path | None:
    """The configured inventory, else one shipped with an offline fixture."""
    if settings.coverage.inventory is not None:
        return resolve_path(settings.coverage.inventory, "")
    path = getattr(source, "inventory_path", None)
    return path if isinstance(path, Path) else None


def expected_hosts(settings: Settings, source: object) -> list[ExpectedHost]:
    path = inventory_path(settings, source)
    return load_inventory(path) if path is not None else []
