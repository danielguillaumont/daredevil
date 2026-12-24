"""Configuration: ``daredevil.yaml`` plus ``DAREDEVIL_*`` environment variables.

Precedence (highest first): explicit init kwargs, environment variables, the YAML file,
then the defaults below. The defaults mirror ``daredevil.example.yaml``; a unit test keeps the
two in sync. Engines never hard-code thresholds; they read them from these models.

Nested environment variables use ``__`` (``DAREDEVIL_HEARTBEAT__MIN_WINDOWS=3``). A few common
settings also have short aliases, listed in ``ENV_ALIASES``.
"""

from __future__ import annotations

import os
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

from daredevil.models import Sense

CONFIG_ENV = "DAREDEVIL_CONFIG"
DEFAULT_CONFIG_FILE = "daredevil.yaml"

# Short env var aliases -> dotted settings path.
ENV_ALIASES: dict[str, str] = {
    "DAREDEVIL_VERDICT_MODEL": "verdict.model",
    "DAREDEVIL_WORKSPACE_ID": "live.workspace_id",
    "DAREDEVIL_TIMESPAN_HOURS": "live.timespan_hours",
}


class HeartbeatConfig(BaseModel):
    """Per-host, per-sense rate baselines (BUILD_PLAN §6.1)."""

    window_minutes: int = Field(15, gt=0)
    baseline_days: int = Field(7, gt=0)
    fallback_history_days: int = Field(
        3, ge=0, description="Below this much history, baseline on all hours, not hour-of-week."
    )
    min_history_hours: int = Field(48, ge=0)
    baseline_guard_hours: float = Field(
        24.0, ge=0, description="Ignore this most recent history so an outage can't hide itself."
    )
    min_windows: int = Field(2, ge=1, description="Consecutive low windows before a gap fires.")
    p10_factor: float = Field(0.25, gt=0)
    min_floor: float = Field(1.0, ge=0)
    min_baseline_p10: float = Field(
        4.0, ge=0, description="Streams whose p10 is below this at a given time can't gap then."
    )
    min_seasonal_samples: int = Field(
        8, ge=1, description="Fewer same-slot samples than this: fall back to all hours."
    )
    gap_lookback_hours: float = Field(
        12.0, gt=0, description="How far before the hunt window to look for a gap's true start."
    )
    min_other_active: int = Field(
        1, ge=0, description="Other senses that must stay active for a per-source gap (DD-002)."
    )
    senses: list[Sense] = ["edr", "eventlog", "sysmon"]  # pydantic copies defaults
    min_other_channels: int = Field(
        2, ge=1, description="Other channels that must keep logging for a channel gap (DD-012)."
    )
    long_horizon_days: int = Field(
        28,
        ge=0,
        description="Reference period for the eligibility floor and DD-026 (0 turns both off).",
    )
    ingestion_lag_minutes: int = Field(
        15,
        ge=0,
        description="Windows this recent are not judged yet: their events may still be arriving.",
    )
    peer_baseline: bool = Field(
        True, description="Hosts with no baseline of their own borrow their host group's median."
    )
    min_peers: int = Field(2, ge=1, description="Peers needed for a peer baseline.")
    fade_ratio: float = Field(
        0.5, gt=0, lt=1, description="DD-026: last week's daily median below this share of before."
    )
    fade_recent_days: int = Field(7, ge=1)
    fade_min_daily_events: float = Field(
        200, ge=0, description="DD-026: streams quieter than this per day are not judged."
    )
    fade_other_ratio: float = Field(
        0.8, gt=0, description="DD-026: another sense must hold at least this share (host busy)."
    )


class TripwireConfig(BaseModel):
    """Event-match detections (BUILD_PLAN §6.3)."""

    burst_minutes: int = Field(10, gt=0, description="Hits closer than this form one finding.")
    fleet_min_hosts: int = Field(
        3, ge=2, description="Same change on this many hosts at once = fleet change (DD-006/011)."
    )
    fleet_window_minutes: int = Field(30, gt=0)
    restart_grace_minutes: int = Field(
        5, gt=0, description="A security service back to running this soon was a restart."
    )
    shutdown_grace_minutes: int = Field(
        5, gt=0, description="Service stops this close before a shutdown are part of it."
    )
    audit_tuning_subcategories: list[str] = Field(
        default=[
            "{0CCE9225-69AE-11D9-BED3-505054503030}",  # Filtering Platform Packet Drop
            "{0CCE9226-69AE-11D9-BED3-505054503030}",  # Filtering Platform Connection
        ],
        description="Noisy audit subcategories whose removal is tuning, not weakening (DD-010).",
    )
    sysmon_config_hashes: list[str] = Field(
        default=[], description="Approved Sysmon configuration SHA256 hashes (DD-011)."
    )
    av_install_lookback_hours: int = Field(24, gt=0, description="DD-004 install evidence.")
    defender_stepdown_minutes: int = Field(30, gt=0, description="DD-004 Defender step-down.")
    dns_vanish_minutes: int = Field(
        120, gt=0, description="EDR domains absent from DNS this long after a hosts edit (DD-013)."
    )
    dns_min_prior_queries: int = Field(
        3, gt=0, description="EDR-domain queries in the prior 24 h needed to expect more."
    )


class EcholocationConfig(BaseModel):
    """Cross-sense comparison (BUILD_PLAN §6.2)."""

    min_active_senses: int = Field(2, ge=1)
    other_senses: list[Sense] = ["network", "dns", "identity", "eventlog"]
    tripwire_lookback_minutes: int = Field(60, ge=0)
    base_confidence: float = 0.5
    per_extra_sense: float = 0.15
    tripwire_bonus: float = 0.1
    max_confidence: float = Field(0.99, le=1.0)
    min_hostmap_confidence: float = Field(0.8, ge=0, le=1)
    min_windows: int = Field(2, ge=1, description="Consecutive blinded windows before a finding.")
    healthy_sensor_states: list[str] = Field(
        default_factory=lambda: ["Active"],
        description="DeviceInfo.SensorHealthState values that mean the sensor is fine.",
    )


class HostMapConfig(BaseModel):
    """How far to trust each kind of host key (BUILD_PLAN §3.2, ``sources/hostmap.py``)."""

    ip_fresh_minutes: int = Field(30, gt=0, description="An IP claim this recent is trusted.")
    ip_window_minutes: int = Field(
        120, gt=0, description="Claims older than this no longer attribute an IP at all."
    )
    ip_fresh: float = Field(0.85, ge=0, le=1)
    ip_stale: float = Field(0.65, ge=0, le=1)
    ip_shared: float = Field(0.55, ge=0, le=1)
    ip_static: float = Field(0.6, ge=0, le=1)
    min_confidence: float = Field(
        0.5, ge=0, le=1, description="Rows resolved below this are not attributed to any host."
    )


class ScentConfig(BaseModel):
    """Driver intelligence for Scent (BUILD_PLAN §6.3, ``senses/scent.py``)."""

    drivers_files: list[Path] = Field(
        default_factory=lambda: [
            Path("tests/fixtures/scent/drivers.jsonl"),
            Path("lab/emulations/KP-KILL-DRIVER/test-blocklist.jsonl"),
            Path("lab/emulations/KP-KILL-DRIVER/test-blocklist.local.jsonl"),
        ],
        description="Snapshots and test blocklists (JSONL); missing files are skipped.",
    )
    snapshot: Path = Field(
        Path("tests/fixtures/scent/drivers.jsonl"),
        description="Where `daredevil scent update` writes the refreshed snapshot.",
    )
    dedupe_minutes: int = Field(
        10, gt=0, description="Sysmon 6 and MDE DriverLoad of one driver within this are one hit."
    )


class CorrelationConfig(BaseModel):
    """Grouping findings into cases (BUILD_PLAN §6.4)."""

    case_window_minutes: int = Field(120, gt=0)
    machine_speed_seconds: int = Field(
        120, gt=0, description="DD-031: window in which the blinding moves must fall."
    )
    machine_speed_min_moves: int = Field(
        3, ge=2, description="DD-031: distinct blinding detections inside the window."
    )


class HuntConfig(BaseModel):
    since_hours: float = Field(24.0, gt=0, description="Default look-back for `hunt`.")


class MaintenanceWindow(BaseModel):
    host_id: str = Field(description="Host ID, or '*' for every host.")
    start: datetime
    end: datetime
    reason: str = ""


class Suppression(BaseModel):
    """An operator's decision to stop alerting on a host, with an owner and an expiry.

    Suppression only ever comes from config. A tag in telemetry can't suppress anything,
    because a local administrator can set a Defender device tag from the device itself
    (threat model T1, DD-014).
    """

    host_id: str = Field(description="Host ID. '*' is not allowed: suppress hosts one by one.")
    owner: str = Field(min_length=1, description="Who decided this, for the audit trail.")
    reason: str = Field(min_length=1)
    expires: datetime = Field(description="After this the suppression stops working.")
    detections: list[str] = Field(
        default_factory=list, description="Only these detection IDs; empty means every one."
    )

    @field_validator("host_id")
    @classmethod
    def _no_wildcard(cls, value: str) -> str:
        if value.strip() in ("", "*"):
            raise ValueError("a suppression names one host; use maintenance_windows for '*'")
        return value.strip().upper()


class BlindingConfig(BaseModel):
    """v3 detections for 2025-26 blinding techniques (DD-016..DD-024)."""

    werfault_parents: list[str] = Field(
        default_factory=lambda: ["svchost.exe", "wermgr.exe", "werfault.exe", "werfaultsecure.exe"],
        description="DD-016: parents that start WerFaultSecure.exe for real crash reports.",
    )
    bindlink_dlls: list[str] = Field(
        default_factory=lambda: ["bindfltapi.dll", "bindlink.dll"],
        description="DD-017: the user-mode bind link API libraries.",
    )
    bindlink_allowed_dirs: list[str] = Field(
        default_factory=lambda: ["c:\\windows\\system32\\", "c:\\windows\\syswow64\\"],
        description="DD-017: processes loading the bind link API from these folders are expected.",
    )
    installer_names: list[str] = Field(
        default_factory=lambda: ["msiexec.exe"],
        description="DD-018: installer processes that may stop a security service on purpose.",
    )
    install_lookback_minutes: int = Field(
        15, gt=0, description="DD-018: an installer this close before the stop is the cause."
    )
    install_return_minutes: int = Field(
        20, gt=0, description="DD-018: a security service not running again after this is lost."
    )
    approved_products: list[str] = Field(
        default_factory=lambda: ["mde", "mdav", "sysmon"],
        description="DD-019: security products (ids in security_products.yaml) you run.",
    )
    exclusion_allowed: list[str] = Field(
        default_factory=list,
        description="DD-020: approved Defender exclusions (path prefixes, extensions, processes).",
    )
    update_failures_min: int = Field(
        3, ge=1, description="DD-024: failed intelligence updates in the window before a finding."
    )


class TamperConfig(BaseModel):
    """DD-015: changes to Daredevil's own content and collection in Azure."""

    content_prefix: str = Field(
        "Daredevil", description="Analytics rules and watchlists whose name starts with this."
    )
    approved_callers: list[str] = Field(
        default_factory=list,
        description="UPNs or app IDs that deploy Daredevil (their changes are not alerts).",
    )
    dcr_names: list[str] = Field(
        default_factory=lambda: ["dcr-daredevil-windows-events"],
        description="Data collection rules that feed Daredevil.",
    )


class AuditConfig(BaseModel):
    """Tamper-evident logs of what Daredevil did (Kingpin runs, KQL sent to the workspace)."""

    query_log: Path = Path("audit/queries.jsonl")
    log_queries: bool = True
    mcp_log: Path = Path("audit/mcp.jsonl")


class ApiConfig(BaseModel):
    """Radar API. The bearer token is read from DAREDEVIL_API_TOKEN, never from this file."""

    token_env: str = "DAREDEVIL_API_TOKEN"  # noqa: S105 - a variable name, not a secret
    min_token_chars: int = Field(32, ge=16)


class KingpinConfig(BaseModel):
    allowed_hosts: list[str] = Field(default_factory=list)
    lab_marker: str = "daredevil-lab"
    audit_log: Path = Path("kingpin/audit.jsonl")
    emulations_dir: Path = Path("lab/emulations")
    evidence_dir: Path = Path("docs/evidence")
    timeout_s: int = Field(
        900, gt=0, description="Longest one lab step may run: a checkpoint, restore or script."
    )
    poll_interval_s: int = Field(30, gt=0)
    hyperv_host: str | None = Field(
        default=None, description="Hyper-V host that owns the lab VMs (None = local)."
    )
    platform: Literal["hyperv", "azure"] = Field(
        "hyperv",
        description=(
            "Where the lab VMs run, which decides how checkpoints are taken: Hyper-V "
            "checkpoints, or Azure OS-disk snapshots (lab/azure/AzureCheckpoint.ps1)."
        ),
    )
    azure_resource_group: str | None = Field(
        default=None, description="Resource group of the Azure lab VMs (platform: azure)."
    )
    addresses: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Host name -> address to connect to, for lab VMs that the operator's DNS can't "
            "resolve (the Azure lab's public IPs). The guard still checks the name, and the "
            "marker probe refuses a host that answers with another computer name."
        ),
    )
    skip_cert_check: bool = Field(
        False,
        description=(
            "Accept the lab VMs' self-signed WinRM HTTPS certificates (SkipCACheck, "
            "SkipCNCheck). Traffic stays encrypted; only the server's identity is not "
            "checked by the certificate, which is why the probe checks the computer name."
        ),
    )
    require_registry_marker: bool = Field(
        True,
        description=(
            "Require the HKLM registry marker. A Defender device tag alone is not enough, "
            "because a local admin can set one from the device itself."
        ),
    )


class RecordedConfig(BaseModel):
    """Public attack recordings (BUILD_PLAN Phase 7): the RECORDED evidence tier."""

    catalog: Path = Field(Path("recorded/catalog.yaml"), description="Pinned recordings.")
    cache_dir: Path = Field(
        Path("~/.cache/daredevil/recorded"), description="Downloads, checked by SHA-256."
    )
    timeout_s: int = Field(120, gt=0, description="Per download.")


GROUP_SECTIONS = ("heartbeat", "tripwire", "blinding", "echolocation", "scent")
"""Settings sections a host group may override. Everything else is global."""


class HostGroupMatch(BaseModel):
    """Which hosts belong to a group. A host matches when any list matches it."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(default_factory=list, description="Host ID globs, e.g. SRV-*.")
    kinds: list[Literal["workstation", "laptop", "server"]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list, description="Any of these host tags.")


class HostGroup(BaseModel):
    """Hosts that need their own thresholds (servers stricter than laptops). First match wins."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]*$")
    match: HostGroupMatch
    overrides: dict[str, dict[str, Any]] = Field(
        default_factory=dict, description=f"Only these sections: {', '.join(GROUP_SECTIONS)}."
    )

    @field_validator("overrides")
    @classmethod
    def _known_sections(cls, value: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        unknown = sorted(set(value) - set(GROUP_SECTIONS))
        if unknown:
            raise ValueError(f"host groups can't override {', '.join(unknown)}")
        return value


class WebhookOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    format: Literal["generic", "slack", "teams"] = "generic"
    url_env: str = Field(
        description="Environment variable holding the URL: webhook URLs are secrets."
    )
    timeout_s: int = Field(10, gt=0)


class SyslogOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    host: str
    port: int = Field(514, gt=0, lt=65536)
    protocol: Literal["udp", "tcp"] = "udp"
    format: Literal["cef", "rfc5424"] = "cef"


class OutputsConfig(BaseModel):
    jsonl: Path | None = Field(None, description="Append every alert as one JSON line.")
    webhooks: list[WebhookOutput] = Field(default_factory=list)
    syslog: list[SyslogOutput] = Field(default_factory=list)


class WatchConfig(BaseModel):
    """`daredevil watch` (BUILD_PLAN Phase 8): hunt on a schedule, alert once per incident."""

    interval_minutes: int = Field(15, gt=0)
    lookback_hours: float = Field(24.0, gt=0, description="Hunt window each run.")
    max_lookback_days: int = Field(
        7, gt=0, description="Open incidents keep the window back to their start, up to this."
    )
    state: Path = Field(Path("state/watch.sqlite"), description="SQLite state store.")
    resolve_after_minutes: int = Field(
        60, gt=0, description="An incident not seen for this long is resolved."
    )
    escalate_after_minutes: list[int] = Field(
        default_factory=lambda: [60, 240],
        description="Each step the incident has lasted raises its severity one level.",
    )
    heartbeat_minutes: int = Field(
        60, gt=0, description="Watch emits its own heartbeat alert this often."
    )
    fail_on: Literal["low", "medium", "high", "critical"] = Field(
        "high", description="`watch --once` exits 4 when an open incident is this severe."
    )
    max_delivery_attempts: int = Field(5, gt=0, description="Then the alert is dropped.")
    outputs: OutputsConfig = Field(default_factory=OutputsConfig)

    @field_validator("escalate_after_minutes")
    @classmethod
    def _ascending(cls, value: list[int]) -> list[int]:
        if value != sorted(set(value)) or any(v <= 0 for v in value):
            raise ValueError("escalate_after_minutes must be positive and ascending")
        return value


class CoverageConfig(BaseModel):
    """What should be seen, and is it (v8 coverage map, DD-030)."""

    inventory: Path | None = Field(
        None,
        description="Expected hosts: CSV (a host/name/displayName column) or an Entra device "
        "export (JSON). Relative paths resolve against the project root.",
    )
    lookback_days: int = Field(7, ge=1, description="Coverage looks this far back.")
    stale_hours: int = Field(24, ge=1, description="A table with no rows this long is stale.")
    # Senses every expected host should report itself (pydantic copies defaults).
    host_local_senses: list[Sense] = ["edr", "eventlog", "sysmon"]
    never_heard_min_windows: int = Field(
        2, ge=1, description="DD-030: windows another sense saw the host in before it counts."
    )


class ContradictionConfig(BaseModel):
    """v7: senses that disagree with what the EDR says (canaries, isolation, health)."""

    canary_marker: str = Field(
        "DDCANARY", pattern=r"^[A-Z0-9]{4,32}$", description="Token in every canary command line."
    )
    canary_interval_minutes: int = Field(15, gt=0)
    canary_tolerance_minutes: int = Field(
        30,
        ge=0,
        description="How late the EDR's copy of a beat may arrive before it counts as missed.",
    )
    canary_min_missed: int = Field(2, ge=1, description="Missed beats in a row before DD-027.")
    isolation_grace_minutes: int = Field(
        5, ge=0, description="DD-028: traffic in flight right after isolation is not counted."
    )
    isolation_min_queries: int = Field(
        3, ge=1, description="DD-028: non-Defender lookups after isolation before it fires."
    )
    unheard_min_health_reports: int = Field(
        1, ge=1, description="DD-029: healthy sensor reports inside the EDR gap."
    )


class EdrConfig(BaseModel):
    """Which EDR this estate runs (v10). Picks the vendor profile in ``data/profiles.yaml``."""

    profile: str = Field(
        "mde",
        description="Vendor profile id: mde, crowdstrike, sentinelone, sophos, elastic, ... "
        "Detections scoped to Defender are skipped under any other profile.",
    )


class NdjsonConfig(BaseModel):
    """Generic NDJSON source (v10): any SIEM export, mapped to Daredevil's tables."""

    mapping: str = Field(
        "ecs",
        description="Built-in mapping (ecs, splunk) or a path to a mapping YAML file.",
    )
    window_minutes: int = Field(15, gt=0, description="Bucket size for event counts.")


class MdeApiConfig(BaseModel):
    """Read-only Defender for Endpoint API: machine actions (isolation) are in no table."""

    enabled: bool = False
    base_url: str = "https://api.security.microsoft.com"
    scope: str = "https://api.securitycenter.microsoft.com/.default"  # VERIFY-IN-LAB
    timeout_s: int = Field(30, gt=0)


class LiveConfig(BaseModel):
    workspace_id: str | None = None
    timespan_hours: float = Field(24.0 * 30, gt=0, description="Covers the 28-day reference.")
    query_timeout_s: int = Field(120, gt=0)


class VerdictConfig(BaseModel):
    """Verdict case files (BUILD_PLAN Phase 4). Read-only tools; recommendations only."""

    model: str = Field(
        "claude-sonnet-5-5", description="Overridden by DAREDEVIL_VERDICT_MODEL when set."
    )
    mode: Literal["auto", "offline", "live"] = Field(
        "auto", description="auto: use the model when an Anthropic credential is set."
    )
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    max_tokens: int = Field(16000, gt=0)
    max_tool_calls: int = Field(8, ge=0)
    max_field_chars: int = Field(
        500, gt=0, description="Telemetry strings sent to the model are cut to this length."
    )


class PathsConfig(BaseModel):
    detections: Path | None = None
    fixtures: Path | None = None
    products: Path | None = None


class Settings(BaseSettings):
    """All Daredevil settings."""

    model_config = SettingsConfigDict(
        env_prefix="DAREDEVIL_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    tripwire: TripwireConfig = Field(default_factory=TripwireConfig)
    blinding: BlindingConfig = Field(default_factory=BlindingConfig)
    echolocation: EcholocationConfig = Field(default_factory=EcholocationConfig)
    hostmap: HostMapConfig = Field(default_factory=HostMapConfig)
    scent: ScentConfig = Field(default_factory=ScentConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    hunt: HuntConfig = Field(default_factory=HuntConfig)
    kingpin: KingpinConfig = Field(default_factory=KingpinConfig)
    live: LiveConfig = Field(default_factory=LiveConfig)
    recorded: RecordedConfig = Field(default_factory=RecordedConfig)
    verdict: VerdictConfig = Field(default_factory=VerdictConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    tamper: TamperConfig = Field(default_factory=TamperConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    watch: WatchConfig = Field(default_factory=WatchConfig)
    contradictions: ContradictionConfig = Field(default_factory=ContradictionConfig)
    coverage: CoverageConfig = Field(default_factory=CoverageConfig)
    mde_api: MdeApiConfig = Field(default_factory=MdeApiConfig)
    edr: EdrConfig = Field(default_factory=EdrConfig)
    ndjson: NdjsonConfig = Field(default_factory=NdjsonConfig)
    host_groups: list[HostGroup] = Field(default_factory=list)
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)
    suppressions: list[Suppression] = Field(default_factory=list)
    ignore_tag: str = Field(
        "daredevil-ignore",
        description="Watched for, not obeyed: a host carrying this tag raises DD-014.",
    )

    @field_validator("maintenance_windows", "suppressions", "host_groups", mode="before")
    @classmethod
    def _none_is_empty(cls, value: Any) -> Any:
        return [] if value is None else value

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        yaml_file = config_file_path()
        sources: list[PydanticBaseSettingsSource] = [init_settings, env_settings]
        if yaml_file is not None:
            sources.append(YamlConfigSettingsSource(settings_cls, yaml_file=yaml_file))
        return tuple(sources)


def config_file_path() -> Path | None:
    """Config file from ``DAREDEVIL_CONFIG``, else ``./daredevil.yaml`` if it exists."""
    explicit = os.environ.get(CONFIG_ENV)
    if explicit:
        return Path(explicit)
    default = Path.cwd() / DEFAULT_CONFIG_FILE
    return default if default.is_file() else None


def _alias_overrides() -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    for env_name, dotted in ENV_ALIASES.items():
        value = os.environ.get(env_name)
        if value is None or value == "":
            continue
        section, key = dotted.split(".", 1)
        overrides.setdefault(section, {})[key] = value
    return overrides


def load_settings(**overrides: Any) -> Settings:
    """Build settings, applying ``ENV_ALIASES`` on top of the normal sources."""
    base = Settings(**overrides)
    aliases = _alias_overrides()
    if not aliases:
        return base
    data = base.model_dump()
    for section, values in aliases.items():
        data[section].update(values)
    return Settings.model_validate(data)


@cache
def project_root() -> Path:
    """Locate the repository root (the folder holding ``detections/`` and ``pyproject.toml``).

    Searches from the working directory upwards, then falls back to the source checkout this
    package was installed from (editable installs).
    """
    candidates = [Path.cwd(), *Path.cwd().parents, Path(__file__).resolve().parents[2]]
    for candidate in candidates:
        if (candidate / "detections").is_dir() and (candidate / "pyproject.toml").is_file():
            return candidate
    return Path.cwd()


def resolve_path(path: Path | None, default: str) -> Path:
    """Resolve a configured path against the project root, or use ``default`` under it."""
    if path is None:
        return project_root() / default
    return path if path.is_absolute() else project_root() / path


def detections_dir(settings: Settings) -> Path:
    return resolve_path(settings.paths.detections, "detections")


def fixtures_dir(settings: Settings) -> Path:
    return resolve_path(settings.paths.fixtures, "tests/fixtures")


def products_file(settings: Settings) -> Path:
    if settings.paths.products is not None:
        return resolve_path(settings.paths.products, "")
    return Path(__file__).parent / "data" / "security_products.yaml"
