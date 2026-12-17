"""Offline telemetry from JSONL fixture directories.

A fixture directory holds::

    manifest.yaml      name, description, start, end, window_minutes, optional base, expect
    hosts.jsonl        one Host per line
    telemetry.jsonl    {"host_id", "window_start", "senses": {...}, "channels": {...}}
    events.jsonl       one TelemetryEvent per line
    identities.jsonl   optional: one IdentityFact per line (host X used IP Y at time T)
    observations.jsonl optional: {"window_start", "sense", "key", "count"} counts keyed by a
                       raw host key (an IP, FQDN or device ID), resolved through ``HostMap``

Any ``.jsonl`` file may instead be ``.jsonl.gz``. A window with no telemetry row counts as
zero on every sense: silence is data. A scenario may set ``base: ../baseline`` to overlay
another fixture: its telemetry rows replace the base counts key by key for the same host and
window, its events, identity facts and observations are appended, and its hosts replace base
hosts with the same ID. Masks apply to base telemetry and events, not to observations.

Observations exercise the same host-identity resolution as the live source: each row is
attributed with ``HostMap.attribute`` at its window, added to that host's sense count, and the
reading's ``mapping_confidence`` becomes the lowest confidence among the rows it counts.
"""

from __future__ import annotations

import gzip
import json
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import IO, Any, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field

from daredevil.config import HostMapConfig
from daredevil.models import SENSES, Host, Sense, SenseReading, TelemetryEvent
from daredevil.sources.hostmap import HostMap, IdentityFact

CHANNEL_SENSE: dict[str, Sense] = {"Microsoft-Windows-Sysmon/Operational": "sysmon"}
"""Channels that belong to a sense other than ``eventlog``."""


class ExpectedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection: str
    host: str
    min_severity: str | None = None


class Mask(BaseModel):
    """Silence part of the base fixture for one host and time span.

    ``senses`` and ``channels`` zero those counts (``["*"]`` means every sense and channel);
    masking a channel also removes its share from the owning sense total. ``tables`` drops base
    events from those tables (``["*"]`` means all). This is how a scenario says "the laptop was
    asleep" or "the EDR went quiet" without copying the whole baseline.
    """

    model_config = ConfigDict(extra="forbid")

    host_id: str
    start: datetime
    end: datetime
    senses: list[str] = Field(default_factory=list)
    channels: list[str] = Field(default_factory=list)
    tables: list[str] = Field(default_factory=list)
    reason: str = ""


class FixtureManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    start: datetime
    end: datetime
    window_minutes: int = 15
    base: str | None = None
    simulated: bool = True
    hunt_hours: float = Field(24.0, gt=0, description="Look-back used by scenario tests.")
    mask: list[Mask] = Field(default_factory=list)
    expect: list[ExpectedFinding] = Field(default_factory=list)
    expect_absent: list[str] = Field(
        default_factory=list, description="Detection IDs that must not fire, or '*' for all."
    )
    notes: str = ""


class FixtureError(ValueError):
    """A fixture directory is missing or malformed."""


def channel_sense(channel: str) -> Sense:
    return CHANNEL_SENSE.get(channel, "eventlog")


def _open_jsonl(directory: Path, stem: str) -> Iterator[dict[str, Any]]:
    plain, packed = directory / f"{stem}.jsonl", directory / f"{stem}.jsonl.gz"
    handle: IO[str]
    if plain.is_file():
        handle = plain.open(encoding="utf-8")
    elif packed.is_file():
        handle = gzip.open(packed, "rt", encoding="utf-8")  # noqa: SIM115 - closed below
    else:
        return
    with handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                yield cast(dict[str, Any], json.loads(line))
            except json.JSONDecodeError as exc:
                raise FixtureError(f"{directory / stem}.jsonl line {lineno}: {exc}") from exc


@dataclass
class _Layer:
    manifest: FixtureManifest
    hosts: dict[str, Host] = field(default_factory=dict)
    counts: dict[tuple[str, datetime], dict[str, int]] = field(default_factory=dict)
    events: list[TelemetryEvent] = field(default_factory=list)
    facts: list[IdentityFact] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    inventory: Path | None = None


class Observation(BaseModel):
    """Events counted for a raw host key (an IP, FQDN or device ID) in one window."""

    model_config = ConfigDict(extra="forbid")

    window_start: datetime
    sense: Sense
    key: str
    count: int = Field(ge=0)
    note: str = ""


def load_manifest(directory: Path) -> FixtureManifest:
    path = directory / "manifest.yaml"
    if not path.is_file():
        raise FixtureError(f"no manifest.yaml in {directory}")
    return FixtureManifest.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def _apply_mask(layer: _Layer, mask: Mask) -> None:
    every = "*" in mask.senses
    for (host_id, window), bucket in layer.counts.items():
        if host_id != mask.host_id or not mask.start <= window < mask.end:
            continue
        if every:
            for key in bucket:
                bucket[key] = 0
            continue
        for channel in mask.channels:
            removed = bucket.get(f"ch:{channel}", 0)
            owner = channel_sense(channel)
            bucket[owner] = max(0, bucket.get(owner, 0) - removed)
            bucket[f"ch:{channel}"] = 0
        for sense in mask.senses:
            bucket[sense] = 0
            if sense in ("eventlog", "sysmon"):
                for key in bucket:
                    if key.startswith("ch:") and channel_sense(key[3:]) == sense:
                        bucket[key] = 0
    if mask.tables:
        drop_all = "*" in mask.tables
        layer.events = [
            e
            for e in layer.events
            if not (
                e.host_id == mask.host_id
                and mask.start <= e.time < mask.end
                and (drop_all or e.table in mask.tables)
            )
        ]


def _load_layer(directory: Path, seen: frozenset[Path] = frozenset()) -> _Layer:
    directory = directory.resolve()
    if directory in seen:
        raise FixtureError(f"fixture base cycle at {directory}")
    manifest = load_manifest(directory)
    if manifest.base:
        layer = _load_layer(directory / manifest.base, seen | {directory})
        layer.manifest = manifest
        for mask in manifest.mask:
            _apply_mask(layer, mask)
    else:
        layer = _Layer(manifest)
    for row in _open_jsonl(directory, "hosts"):
        host = Host.model_validate(row)
        layer.hosts[host.host_id] = host
    for row in _open_jsonl(directory, "telemetry"):
        key = (str(row["host_id"]), datetime.fromisoformat(row["window_start"]))
        bucket = layer.counts.setdefault(key, {})
        for sense, count in (row.get("senses") or {}).items():
            bucket[sense] = int(count)
        for channel, count in (row.get("channels") or {}).items():
            bucket[f"ch:{channel}"] = int(count)
    layer.events.extend(
        TelemetryEvent.model_validate(row) for row in _open_jsonl(directory, "events")
    )
    if (directory / "inventory.csv").is_file():
        layer.inventory = directory / "inventory.csv"
    layer.facts.extend(IdentityFact.model_validate(r) for r in _open_jsonl(directory, "identities"))
    layer.observations.extend(
        Observation.model_validate(r) for r in _open_jsonl(directory, "observations")
    )
    return layer


def _key(*names: str) -> Callable[[str], bool]:
    return lambda key: key in names


FIXTURE_EDR_TABLES = (
    "DeviceInfo", "DeviceEvents", "DeviceProcessEvents", "DeviceNetworkEvents",
    "DeviceRegistryEvents", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceNetworkInfo",
)  # fmt: skip
# Table -> which count keys (sense or "ch:<channel>") stand for it in a fixture.
FIXTURE_TABLE_KEYS: dict[str, Callable[[str], bool]] = {
    **{t: _key("edr") for t in FIXTURE_EDR_TABLES},
    "SecurityEvent": _key("ch:Security"),
    "Event": lambda k: k.startswith("ch:") and k != "ch:Security",
    "Heartbeat": lambda k: k.startswith("ch:"),  # the AMA agent's own heartbeat
    "DnsEvents": _key("dns"),
    "CommonSecurityLog": _key("network"),
    "SigninLogs": _key("identity"),
    "IdentityLogonEvents": _key("identity"),
    # Daredevil's own alerts (DD-031 reads them) exist whenever anything they come from does.
    "SecurityAlert": lambda k: True,
}


class FixtureSource:
    """``TelemetrySource`` over a fixture directory."""

    def __init__(
        self,
        directory: Path | str,
        hostmap: HostMapConfig | None = None,
        *,
        layer: _Layer | None = None,
    ) -> None:
        self.directory = Path(directory)
        if layer is None:
            if not self.directory.is_dir():
                raise FixtureError(f"fixture directory not found: {self.directory}")
            layer = _load_layer(self.directory)
        self.manifest = layer.manifest
        self.inventory_path = layer.inventory
        self._hosts = layer.hosts
        self._counts = layer.counts
        self._events = sorted(layer.events, key=lambda e: e.time)
        self.host_map = HostMap(list(layer.hosts.values()), layer.facts, hostmap)
        self._confidence: dict[tuple[str, datetime, str], float] = {}
        self.unattributed = 0
        for obs in layer.observations:
            res = self.host_map.attribute(obs.key, obs.window_start)
            if res.host_id is None or res.host_id not in self._hosts:
                self.unattributed += obs.count
                continue
            bucket = self._counts.setdefault((res.host_id, obs.window_start), {})
            bucket[obs.sense] = bucket.get(obs.sense, 0) + obs.count
            ckey = (res.host_id, obs.window_start, obs.sense)
            self._confidence[ckey] = min(self._confidence.get(ckey, 1.0), res.confidence)
        self._channels: dict[str, set[str]] = defaultdict(set)
        for (host_id, _), bucket in self._counts.items():
            self._channels[host_id].update(k[3:] for k in bucket if k.startswith("ch:"))

    @property
    def name(self) -> str:
        return f"fixture:{self.manifest.name}"

    @property
    def simulated(self) -> bool:
        return self.manifest.simulated

    @property
    def window_minutes(self) -> int:
        return self.manifest.window_minutes

    def time_range(self) -> tuple[datetime, datetime]:
        return self.manifest.start, self.manifest.end

    def hosts(self) -> list[Host]:
        return sorted(self._hosts.values(), key=lambda h: h.host_id)

    def _windows(self, start: datetime, end: datetime) -> Iterator[datetime]:
        step = timedelta(minutes=self.window_minutes)
        lo, hi = max(start, self.manifest.start), min(end, self.manifest.end)
        offset = (lo - self.manifest.start) % step
        current = lo if not offset else lo + (step - offset)
        while current < hi:
            yield current
            current += step

    def readings(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        senses: Iterable[Sense] | None = None,
        by_channel: bool = False,
    ) -> list[SenseReading]:
        wanted = set(senses) if senses is not None else set(SENSES)
        host_ids = [host_id] if host_id else [h.host_id for h in self.hosts()]
        out: list[SenseReading] = []
        for hid in host_ids:
            channels = sorted(self._channels.get(hid, set()))
            for window in self._windows(start, end):
                bucket = self._counts.get((hid, window), {})
                if by_channel:
                    out.extend(
                        SenseReading(
                            host_id=hid,
                            sense=channel_sense(channel),
                            window_start=window,
                            event_count=bucket.get(f"ch:{channel}", 0),
                            channel=channel,
                        )
                        for channel in channels
                        if channel_sense(channel) in wanted
                    )
                else:
                    out.extend(
                        SenseReading(
                            host_id=hid,
                            sense=sense,
                            window_start=window,
                            event_count=bucket.get(sense, 0),
                            mapping_confidence=self._confidence.get((hid, window, sense), 1.0),
                        )
                        for sense in SENSES
                        if sense in wanted
                    )
        return out

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        table_set = set(tables) if tables is not None else None
        id_set = set(event_ids) if event_ids is not None else None
        return [
            e
            for e in self._events
            if start <= e.time < end
            and (host_id is None or e.host_id == host_id)
            and (table_set is None or e.table in table_set)
            and (id_set is None or e.event_id in id_set)
        ]

    def table_freshness(
        self, tables: Iterable[str], start: datetime, end: datetime
    ) -> dict[str, datetime | None]:
        """When each table last had a row in ``[start, end)`` (None: no rows).

        Fixtures hold per-window counts per sense and channel rather than per table, so a table
        also counts as seen in a window where the sense or channel it feeds had events
        (``FIXTURE_TABLE_KEYS``): an approximation of the table, good enough for coverage.
        """
        step = timedelta(minutes=self.window_minutes)
        wanted = list(tables)
        last: dict[str, datetime | None] = dict.fromkeys(wanted)
        for event in self._events:
            if event.table in last and start <= event.time < end:
                seen = last[event.table]
                last[event.table] = max(seen, event.time) if seen else event.time
        for (_, window), bucket in self._counts.items():
            if not start <= window < end:
                continue
            for table in wanted:
                keys = FIXTURE_TABLE_KEYS.get(table)
                if keys is None or not any(n > 0 and keys(k) for k, n in bucket.items()):
                    continue
                seen, done = last[table], window + step
                last[table] = max(seen, done) if seen else done
        return last

    def inject(self, events: Iterable[TelemetryEvent]) -> int:
        """Add replayed events (Kingpin ``replay`` emulations). Returns how many were added."""
        added = [e.model_copy(update={"replay": True}) for e in events]
        self._events = sorted([*self._events, *added], key=lambda e: e.time)
        return len(added)
