"""Core data models shared across Daredevil modules.

Everything that crosses a module boundary is one of these Pydantic models: readings and events
come out of a ``TelemetrySource``, engines turn them into ``Finding`` objects, correlation
groups findings into ``Case`` objects, Kingpin writes ``EvidenceRecord`` rows and Verdict
produces a ``CaseFile``.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

Sense = Literal["edr", "eventlog", "sysmon", "network", "dns", "identity"]
SENSES: tuple[Sense, ...] = ("edr", "eventlog", "sysmon", "network", "dns", "identity")

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}

Family = Literal["kill", "silence", "deceive", "erase"]
Module = Literal["heartbeat", "echolocation", "tripwire", "scent"]
HostKind = Literal["workstation", "laptop", "server"]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Host(_Frozen):
    """A monitored endpoint and the identifiers each sense might use for it."""

    host_id: str = Field(description="Canonical host identifier (upper-case NetBIOS name).")
    fqdn: str | None = None
    device_id: str | None = Field(default=None, description="Defender for Endpoint DeviceId.")
    aad_device_id: str | None = Field(default=None, description="Entra ID device ID.")
    ips: tuple[str, ...] = ()
    kind: HostKind = "workstation"
    tags: tuple[str, ...] = ()


class SenseReading(_Frozen):
    """Event count for one host, one sense, one time window (15-minute buckets by default).

    ``channel`` narrows a reading to one provider or event channel (for example ``Security`` or
    ``Microsoft-Windows-Windows Defender/Operational``); ``None`` means the whole sense.
    """

    host_id: str
    sense: Sense
    window_start: datetime
    event_count: int = Field(ge=0)
    baseline_p50: float | None = None
    baseline_p10: float | None = None
    channel: str | None = None
    mapping_confidence: float = Field(
        1.0,
        ge=0.0,
        le=1.0,
        description="Lowest host-identity confidence among the rows counted (sources/hostmap).",
    )


class TelemetryEvent(_Frozen):
    """A single notable raw event, shaped like a Sentinel / Defender XDR row.

    ``table`` is the Log Analytics table the row would live in (``SecurityEvent``, ``Event``,
    ``DeviceEvents``, ``DeviceInfo``, ``DnsEvents`` ...). ``fields`` carries the remaining
    columns using the table's own column names so reference implementations read like the KQL.
    """

    time: datetime
    host_id: str
    table: str
    event_id: int | None = None
    channel: str | None = None
    provider: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)
    replay: bool = Field(
        default=False, description="True when injected by a Kingpin replay emulation."
    )


class Finding(_Frozen):
    """A detection hit for one host."""

    detection_id: str
    title: str
    host_id: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    family: Family
    module: Module
    attack: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    senses_silent: tuple[str, ...] = ()
    senses_active: tuple[str, ...] = ()
    summary: str = ""
    evidence: tuple[dict[str, Any], ...] = ()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def finding_id(self) -> str:
        """Stable ID so the same hit gets the same ID across runs."""
        key = f"{self.detection_id}|{self.host_id}|{self.first_seen.isoformat()}"
        return "F-" + hashlib.sha256(key.encode()).hexdigest()[:12]


class TimelineEntry(_Frozen):
    time: datetime
    source: str
    description: str
    finding_id: str | None = None


class Case(_Frozen):
    """Findings on one host grouped within the correlation window (BUILD_PLAN §6.4)."""

    case_id: str
    host_id: str
    severity: Severity
    attack: tuple[str, ...]
    families: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    findings: tuple[Finding, ...]
    timeline: tuple[TimelineEntry, ...]


EvidenceMode = Literal["lab", "replay", "simulated"]


class EvidenceRecord(_Frozen):
    """Outcome of one Kingpin emulation run."""

    run_id: str
    technique_id: str
    detection_id: str
    host: str
    started_at: datetime
    detected: bool
    time_to_detect_s: float | None
    alert_ref: str | None
    reverted: bool
    operator: str
    mode: EvidenceMode = "lab"
    notes: str = ""


class CaseFileSense(_Frozen):
    sense: str
    state: Literal["silent", "active", "degraded", "unknown"]
    detail: str


class CaseFile(_Frozen):
    """Verdict's structured case file. Recommendations only; nothing is executed."""

    case_id: str
    host_id: str
    headline: str
    summary: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    timeline: tuple[TimelineEntry, ...]
    senses: tuple[CaseFileSense, ...]
    attack: tuple[str, ...]
    containment: tuple[str, ...]
    next_queries: tuple[str, ...] = ()
    generated_by: str = Field(description="Model ID, or 'offline-fixture'.")
    simulated: bool = False
