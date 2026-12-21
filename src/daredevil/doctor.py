"""``daredevil doctor``: is this install ready, and what can the workspace support?

Every check is read-only. Live checks run queries; lab checks only open a TCP connection to
the WinRM port of hosts listed in ``kingpin.allowed_hosts``.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from daredevil.config import Settings, config_file_path, detections_dir, fixtures_dir
from daredevil.detections.registry import validate_directory
from daredevil.sources import kql
from daredevil.sources.fixture import FixtureError, FixtureSource
from daredevil.sources.loganalytics import AzureLogsRunner, QueryRunner

Status = Literal["ok", "warn", "fail", "skip"]
Connector = Callable[[tuple[str, int], float], object]

DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
SYSMON_SOURCE = "Microsoft-Windows-Sysmon"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str


def workspace_mode(tables: set[str]) -> str:
    """``p2`` (Defender for Endpoint advanced hunting), ``eventlog-only`` or ``none``."""
    if {"DeviceInfo", "DeviceEvents"} & tables:
        return "p2"
    if {"SecurityEvent", "Event"} & tables:
        return "eventlog-only"
    return "none"


def _config_check() -> Check:
    path = config_file_path()
    if path is None:
        return Check("config", "ok", "built-in defaults (no daredevil.yaml)")
    if not path.is_file():
        return Check("config", "fail", f"DAREDEVIL_CONFIG points to a missing file: {path}")
    return Check("config", "ok", str(path))


def _detections_check(settings: Settings) -> Check:
    detections, problems = validate_directory(detections_dir(settings))
    if problems:
        return Check("detections", "fail", f"{len(problems)} problem(s): {problems[0]}")
    return Check("detections", "ok", f"{len(detections)} detection(s) valid")


def _fixtures_check(settings: Settings, offline: Path | None) -> Check:
    target = offline or fixtures_dir(settings) / "baseline"
    try:
        source = FixtureSource(target)
    except FixtureError as exc:
        return Check("offline fixtures", "warn" if offline is None else "fail", str(exc))
    return Check("offline fixtures", "ok", f"{source.name}: {len(source.hosts())} host(s)")


def _live_checks(settings: Settings, runner: QueryRunner | None) -> list[Check]:
    workspace = settings.live.workspace_id
    if not workspace:
        return [Check("live workspace", "skip", "not configured (set DAREDEVIL_WORKSPACE_ID)")]
    try:
        active = runner or AzureLogsRunner(workspace, timeout_s=settings.live.query_timeout_s)
        end = datetime.now(UTC)
        start = end - timedelta(days=1)
        tables = {str(r["Table"]) for r in active.run(kql.table_presence_query(), start, end)}
        channels = active.run(kql.channel_presence_query(), start, end)
    except Exception as exc:  # credential, network and query errors all land here
        return [Check("live workspace", "fail", f"{type(exc).__name__}: {exc}")]

    checks = [Check("live workspace", "ok", f"query ok; tables with data: {len(tables)}")]
    mode = workspace_mode(tables)
    detail = {
        "p2": "Defender for Endpoint P2 tables present: full fidelity",
        "eventlog-only": "no Device* tables: Event Log / Sysmon fallbacks only (see ADR 0001)",
        "none": "no Device*, SecurityEvent or Event data in the last day",
    }[mode]
    checks.append(Check("workspace mode", "ok" if mode == "p2" else "warn", f"{mode}: {detail}"))
    for table in kql.TABLE_PROBES:
        if table not in tables:
            checks.append(Check(f"table {table}", "warn", "no data in the last day"))
    logs = {str(r.get("EventLog")) for r in channels}
    sources = {str(r.get("Source")) for r in channels}
    for label, present in (
        ("DCR: Defender Operational", DEFENDER_CHANNEL in logs),
        ("DCR: Sysmon", SYSMON_SOURCE in sources),
    ):
        status: Status = "ok" if present else "warn"
        checks.append(Check(label, status, "arriving in Event" if present else "not collected"))
    return checks


def _lab_checks(settings: Settings, connect: Connector) -> list[Check]:
    hosts = settings.kingpin.allowed_hosts
    if not hosts:
        return [Check("lab hosts", "skip", "kingpin.allowed_hosts is empty")]
    # Azure lab VMs are reached by address: the operator's DNS doesn't know their names.
    addresses = {name.upper(): value for name, value in settings.kingpin.addresses.items()}
    checks = []
    for host in hosts:
        target = addresses.get(host.upper(), host)
        reachable = None
        for port in (5986, 5985):
            try:
                connect((target, port), 3.0)
            except OSError:
                continue
            reachable = port
            break
        if reachable:
            checks.append(Check(f"lab {host}", "ok", f"WinRM port {reachable} reachable"))
        else:
            checks.append(Check(f"lab {host}", "warn", "WinRM (5985/5986) not reachable"))
    return checks


def _tcp_connect(address: tuple[str, int], timeout: float) -> object:
    with socket.create_connection(address, timeout=timeout):
        return True


def run_doctor(
    settings: Settings,
    offline: Path | None = None,
    *,
    runner: QueryRunner | None = None,
    connect: Connector = _tcp_connect,
) -> list[Check]:
    return [
        _config_check(),
        _detections_check(settings),
        _fixtures_check(settings, offline),
        *_live_checks(settings, runner),
        *_lab_checks(settings, connect),
    ]
