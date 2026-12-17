"""Generic NDJSON source (v10): replay any SIEM export through every detection.

A directory (or one file) of ``*.ndjson`` / ``*.jsonl`` files, optionally gzipped, holds two
kinds of rows:

* **raw events** from the SIEM, in whatever shape it exports (Elastic ECS, Splunk). A *mapping*
  (``data/mappings/<name>.yaml`` or your own file) says where the time, host, event ID, channel,
  provider and event data are, and which rule turns a row into a Daredevil table (``Event``,
  ``SecurityEvent``, ``DnsEvents`` ...) and sense. Mapped rows count towards their sense and
  channel, and rows with a table are kept for the Tripwire and Scent rules.
* **summary rows**, the result of a stats export (``| bin _time span=15m | stats count by host,
  sense``): ``{"window_start", "host", "sense" or "channel", "count"}``. Baselines need weeks of
  counts, not weeks of raw events, so this is how history is fed in cheaply.

An optional ``export.yaml`` beside the files names the export, its mapping and whether it is
synthetic (``simulated: true``); an optional ``hosts.ndjson`` lists ``Host`` rows. Otherwise
hosts are derived from the host names seen (short name, upper case).

Rows no rule matches are skipped and counted in ``unmapped``: check it before trusting a quiet
result, because an unmapped EDR is a silent EDR.
"""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field

from daredevil.config import HostMapConfig, NdjsonConfig
from daredevil.models import SENSES, Host, Sense, TelemetryEvent
from daredevil.sources.fixture import (
    FixtureError,
    FixtureManifest,
    FixtureSource,
    _Layer,
    channel_sense,
)

MAPPINGS_DIR = Path(__file__).resolve().parent.parent / "data" / "mappings"
SUFFIXES = (".ndjson", ".jsonl", ".ndjson.gz", ".jsonl.gz")
SUMMARY_KEYS = frozenset({"window_start", "host", "count"})
TABLE_SENSE: dict[str, Sense] = {
    "DnsEvents": "dns",
    "CommonSecurityLog": "network",
    "SigninLogs": "identity",
    "IdentityLogonEvents": "identity",
}
_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

Scalar = str | int | float | bool


class Rule(BaseModel):
    """First rule whose ``when`` matches decides what a row is."""

    model_config = ConfigDict(extra="forbid")

    when: dict[str, Scalar | list[Scalar]] = Field(
        description="Dotted path -> value, list of values, or '*' (present and not empty)."
    )
    sense: Sense | None = None
    table: str | None = Field(None, description="Keep the row as an event of this table.")
    fields: dict[str, str] = Field(
        default_factory=dict, description="Extra event fields: target name -> dotted path."
    )

    def matches(self, row: dict[str, Any]) -> bool:
        for path, wanted in self.when.items():
            value = lookup(row, path)
            if wanted == "*":
                if value in (None, "", [], {}):
                    return False
            elif isinstance(wanted, list):
                if not any(_same(value, w) for w in wanted):
                    return False
            elif not _same(value, wanted):
                return False
        return True


class Mapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    time: str
    host: str
    event_id: str | None = None
    channel: str | None = None
    provider: str | None = None
    event_data: list[str] = Field(
        default_factory=list,
        description="Paths of objects whose keys become event fields ('.' is the row itself).",
    )
    rules: list[Rule]


class ExportInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    description: str = ""
    mapping: str | None = None
    simulated: bool = False
    window_minutes: int | None = Field(None, gt=0)


def _same(value: Any, wanted: Scalar) -> bool:
    if value is None:
        return False
    if isinstance(wanted, str) or isinstance(value, str):
        return str(value).lower() == str(wanted).lower()
    return bool(value == wanted)


def lookup(row: dict[str, Any], path: str) -> Any:
    """``a.b.c`` through nested objects; a flat key containing dots wins (Splunk, ECS flat)."""
    if path in row:
        return row[path]
    current: Any = row
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def parse_time(value: Any) -> datetime:
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = value / 1000 if value > 1e11 else value  # epoch ms (FDR) or s
        return datetime.fromtimestamp(seconds, tz=UTC)
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"\d+(\.\d+)?", text):
            return parse_time(float(text))
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    raise ValueError(f"not a time: {value!r}")


def host_key(name: Any) -> str:
    """Canonical host ID: the short name in upper case (IPs unchanged)."""
    text = str(name).strip()
    if _IP.match(text):
        return text
    return text.split(".")[0].upper()


def load_mapping(name_or_path: str) -> Mapping:
    path = Path(name_or_path)
    if not path.suffix:
        path = MAPPINGS_DIR / f"{name_or_path}.yaml"
    if not path.is_file():
        known = ", ".join(sorted(p.stem for p in MAPPINGS_DIR.glob("*.yaml")))
        raise FixtureError(f"no NDJSON mapping {name_or_path!r} (built in: {known})")
    return Mapping.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def export_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(
        p
        for p in path.iterdir()
        if p.is_file() and p.name.endswith(SUFFIXES) and not p.name.startswith("hosts.")
    )


def is_ndjson_export(path: Path) -> bool:
    """A file, or a directory without a fixture manifest that holds NDJSON files."""
    if path.is_file():
        return path.name.endswith(SUFFIXES)
    return path.is_dir() and not (path / "manifest.yaml").is_file() and bool(export_files(path))


def _rows(path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    handle: IO[str]
    if path.name.endswith(".gz"):
        handle = gzip.open(path, "rt", encoding="utf-8")  # noqa: SIM115 - closed below
    else:
        handle = path.open(encoding="utf-8")
    with handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise FixtureError(f"{path} line {lineno}: {exc}") from exc
            if isinstance(row, dict):
                yield lineno, cast(dict[str, Any], row)


def _floor(t: datetime, step: timedelta) -> datetime:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    return t - ((t - epoch) % step)


class NdjsonSource(FixtureSource):
    """``TelemetrySource`` over a SIEM export. Behaves like a fixture once loaded."""

    def __init__(
        self,
        path: Path | str,
        config: NdjsonConfig | None = None,
        hostmap: HostMapConfig | None = None,
    ) -> None:
        path = Path(path)
        if not path.exists():
            raise FixtureError(f"NDJSON export not found: {path}")
        root = path if path.is_dir() else path.parent
        info = ExportInfo()
        if (root / "export.yaml").is_file():
            info = ExportInfo.model_validate(
                yaml.safe_load((root / "export.yaml").read_text(encoding="utf-8")) or {}
            )
        config = config or NdjsonConfig()
        self.mapping = load_mapping(info.mapping or config.mapping)
        step = timedelta(minutes=info.window_minutes or config.window_minutes)
        self.unmapped = 0
        self.rows = 0
        counts: dict[tuple[str, datetime], dict[str, int]] = {}
        events: list[TelemetryEvent] = []
        names: dict[str, str] = {}

        def bump(host: str, window: datetime, key: str, n: int) -> None:
            bucket = counts.setdefault((host, window), {})
            bucket[key] = bucket.get(key, 0) + n

        for file in export_files(path):
            for lineno, row in _rows(file):
                self.rows += 1
                try:
                    if {"window_start", "host"} <= row.keys() and (
                        "senses" in row or "channels" in row
                    ):
                        host = host_key(row["host"])
                        window = _floor(parse_time(row["window_start"]), step)
                        for sense, n in (row.get("senses") or {}).items():
                            if sense in SENSES:
                                bump(host, window, sense, int(n))
                        for channel, n in (row.get("channels") or {}).items():
                            bump(host, window, f"ch:{channel}", int(n))
                        names.setdefault(host, str(row["host"]))
                        continue
                    if row.keys() >= SUMMARY_KEYS:
                        host = host_key(row["host"])
                        window = _floor(parse_time(row["window_start"]), step)
                        if row.get("channel"):
                            bump(host, window, f"ch:{row['channel']}", int(row["count"]))
                        if row.get("sense") in SENSES:
                            bump(host, window, str(row["sense"]), int(row["count"]))
                        names.setdefault(host, str(row["host"]))
                        continue
                    event = map_row(self.mapping, row)
                except (ValueError, KeyError, TypeError) as exc:
                    raise FixtureError(f"{file} line {lineno}: {exc}") from exc
                if event is None:
                    self.unmapped += 1
                    continue
                sense, telemetry = event
                window = _floor(telemetry.time, step)
                bump(telemetry.host_id, window, sense, 1)
                if telemetry.channel and telemetry.table in ("Event", "SecurityEvent"):
                    bump(telemetry.host_id, window, f"ch:{telemetry.channel}", 1)
                names.setdefault(telemetry.host_id, str(lookup(row, self.mapping.host)))
                if telemetry.table:
                    events.append(telemetry)
        if not counts:
            raise FixtureError(f"no rows mapped in {path} (mapping {self.mapping.name})")
        windows = [w for _, w in counts]
        manifest = FixtureManifest(
            name=info.name or root.name,
            description=info.description,
            start=min(windows),
            end=max(windows) + step,
            window_minutes=int(step.total_seconds() // 60),
            simulated=info.simulated,
        )
        layer = _Layer(manifest)
        hosts_file = next(
            (root / n for n in ("hosts.ndjson", "hosts.jsonl") if (root / n).is_file()), None
        )
        if hosts_file is not None:
            for _, row in _rows(hosts_file):
                host_row = Host.model_validate(row)
                layer.hosts[host_row.host_id] = host_row
        for host, raw in names.items():
            if host not in layer.hosts:
                fqdn = raw if "." in raw and not _IP.match(raw) else None
                layer.hosts[host] = Host(host_id=host, fqdn=fqdn)
        layer.counts = counts
        layer.events = [e for e in events if e.table]
        super().__init__(root, hostmap, layer=layer)

    @property
    def name(self) -> str:
        return f"ndjson:{self.manifest.name}"


def map_row(m: Mapping, row: dict[str, Any]) -> tuple[Sense, TelemetryEvent] | None:
    """(sense, event) for a raw row, or None when no rule matches. The event's table is empty
    for rows that only count (an EDR sense rule without a table)."""
    rule = next((r for r in m.rules if r.matches(row)), None)
    if rule is None:
        return None
    host_value = lookup(row, m.host)
    if host_value in (None, ""):
        return None
    channel = lookup(row, m.channel) if m.channel else None
    sense = rule.sense
    if sense is None and rule.table in ("Event", "SecurityEvent"):
        sense = channel_sense(str(channel)) if channel else "eventlog"
    if sense is None and rule.table:
        sense = TABLE_SENSE.get(rule.table, "edr" if rule.table.startswith("Device") else None)
    if sense is None:
        raise ValueError(f"mapping {m.name}: a rule matched but gives no sense")
    fields: dict[str, Any] = {}
    for path in m.event_data:
        data = row if path == "." else lookup(row, path)
        if isinstance(data, dict):
            fields.update(data)
    for target, path in rule.fields.items():
        value = lookup(row, path)
        if value is not None:
            fields[target] = value
    event_id = lookup(row, m.event_id) if m.event_id else None
    provider = lookup(row, m.provider) if m.provider else None
    return sense, TelemetryEvent(
        time=parse_time(lookup(row, m.time)),
        host_id=host_key(host_value),
        table=rule.table or "",
        event_id=int(event_id) if event_id not in (None, "") else None,
        channel=str(channel) if channel else None,
        provider=str(provider) if provider else None,
        fields=fields,
    )
