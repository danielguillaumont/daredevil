"""Kingpin's hard safety guard (BUILD_PLAN 7.1).

Before anything touches a host, ``authorize`` requires all of:

1. the host is listed in ``kingpin.allowed_hosts``, is not this machine and is not loopback;
2. the host carries the lab marker: registry ``HKLM\\SOFTWARE\\Daredevil\\Lab = 1`` read over
   WinRM, or, only when ``kingpin.require_registry_marker`` is off, the Defender device tag
   ``kingpin.lab_marker`` (``daredevil-lab``). The tag alone is not enough by default: a local
   administrator can set a device tag from the device itself (DD-014);
3. the technique folder exists with ``technique.yaml`` and a non-empty ``emulate.ps1`` *and*
   ``revert.ps1`` (replay techniques need ``replay.jsonl`` instead, since they change nothing).

Every decision, refusal or authorization, is appended to the audit log. There is deliberately
no ``force``/``skip`` parameter anywhere in this module, and no CLI flag that reaches one.
"""

from __future__ import annotations

import contextlib
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from daredevil.config import Settings, resolve_path
from daredevil.kingpin import audit
from daredevil.kingpin.catalog import (
    TECHNIQUE_ID,
    CatalogError,
    TechniqueSpec,
    load_technique,
)

REGISTRY_MARKER = r"HKLM\SOFTWARE\Daredevil\Lab"
LOOPBACK = frozenset({"LOCALHOST", "127.0.0.1", "::1", ".", "0.0.0.0"})  # noqa: S104 - deny list
HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

RefusalCode = Literal[
    "invalid-host",
    "unknown-host",
    "local-host",
    "missing-marker",
    "unknown-technique",
    "invalid-technique",
    "missing-emulate",
    "missing-revert",
    "missing-replay",
]


class GuardRefusal(Exception):  # noqa: N818 - a refusal is the expected outcome, not an error
    """Kingpin refused to run. ``code`` says which safety check failed."""

    def __init__(self, code: RefusalCode, message: str) -> None:
        super().__init__(message)
        self.code: RefusalCode = code


class MarkerProbe(Protocol):
    """Read-only lookups of the lab marker. Either method may raise if the host is unreachable."""

    def registry_marker(self, host: str) -> int | None: ...

    def device_tags(self, host: str) -> frozenset[str]: ...


@dataclass(frozen=True)
class HostClearance:
    host: str
    marker: Literal["registry", "device-tag"]


@dataclass(frozen=True)
class TechniqueClearance:
    spec: TechniqueSpec
    folder: Path

    @property
    def kind(self) -> str:
        return self.spec.kind


@dataclass(frozen=True)
class Clearance:
    host: HostClearance
    technique: TechniqueClearance


def normalise_host(name: str) -> str:
    """``win11-lab-02.lab.example`` -> ``WIN11-LAB-02``."""
    return name.strip().split(".")[0].upper()


def local_names() -> frozenset[str]:
    names = {socket.gethostname()}
    with contextlib.suppress(OSError):
        names.add(socket.getfqdn())
    return frozenset(normalise_host(n) for n in names if n)


def check_host(
    host: str,
    settings: Settings,
    probe: MarkerProbe,
    *,
    this_machine: Iterable[str] | None = None,
) -> HostClearance:
    """Refuse unless ``host`` is allow-listed, remote, and carries the lab marker."""
    raw = host.strip()
    if raw.upper() in LOOPBACK:
        raise GuardRefusal("local-host", f"refusing loopback target {host!r}")
    if not HOSTNAME.match(raw):
        raise GuardRefusal("invalid-host", f"{host!r} is not a valid host name")
    name = normalise_host(raw)
    allowed = {normalise_host(h) for h in settings.kingpin.allowed_hosts if h.strip()}
    if name not in allowed:
        listed = ", ".join(sorted(allowed)) or "nothing"
        raise GuardRefusal(
            "unknown-host", f"{name} is not in kingpin.allowed_hosts (allowed: {listed})"
        )
    mine = local_names() if this_machine is None else {normalise_host(n) for n in this_machine}
    if name in mine:
        raise GuardRefusal("local-host", f"{name} is this machine; Kingpin only targets lab VMs")

    problems: list[str] = []
    try:
        value = probe.registry_marker(name)
    except Exception as exc:
        problems.append(f"registry probe failed ({type(exc).__name__}: {exc})")
    else:
        if value == 1:
            return HostClearance(name, "registry")
        problems.append(f"{REGISTRY_MARKER} is {value!r}, expected 1")
    try:
        tags = probe.device_tags(name)
    except Exception as exc:
        problems.append(f"device tag lookup failed ({type(exc).__name__}: {exc})")
    else:
        marker = settings.kingpin.lab_marker
        if marker in tags and not settings.kingpin.require_registry_marker:
            return HostClearance(name, "device-tag")
        if marker in tags:
            problems.append(
                f"device tag {marker!r} is present but kingpin.require_registry_marker is on "
                "(a local admin can set a device tag from the device itself)"
            )
        else:
            problems.append(f"device tag {marker!r} not present")
    raise GuardRefusal("missing-marker", f"{name} has no lab marker: " + "; ".join(problems))


def _has_code(path: Path) -> bool:
    """True when a PowerShell file contains something other than comments and whitespace."""
    if not path.is_file():
        return False
    text = re.sub(r"<#.*?#>", "", path.read_text(encoding="utf-8-sig"), flags=re.DOTALL)
    return any(line.strip() and not line.strip().startswith("#") for line in text.splitlines())


def check_technique(technique_id: str, settings: Settings) -> TechniqueClearance:
    """Refuse unless the technique exists and can be reverted (or is a pure replay)."""
    if not TECHNIQUE_ID.match(technique_id):
        raise GuardRefusal("invalid-technique", f"{technique_id!r} is not a technique id")
    root = resolve_path(settings.kingpin.emulations_dir, "lab/emulations")
    folder = root / technique_id
    if not folder.is_dir():
        raise GuardRefusal("unknown-technique", f"no emulation folder {folder}")
    try:
        spec = load_technique(folder)
    except CatalogError as exc:
        raise GuardRefusal("invalid-technique", str(exc)) from exc
    if spec.kind == "replay":
        if not (folder / "replay.jsonl").is_file():
            raise GuardRefusal("missing-replay", f"{technique_id}: replay.jsonl is missing")
        return TechniqueClearance(spec, folder)
    if not _has_code(folder / "revert.ps1"):
        raise GuardRefusal(
            "missing-revert", f"{technique_id}: revert.ps1 is missing or empty; refusing to run"
        )
    if not _has_code(folder / "emulate.ps1"):
        raise GuardRefusal("missing-emulate", f"{technique_id}: emulate.ps1 is missing or empty")
    return TechniqueClearance(spec, folder)


def audit_log(settings: Settings) -> Path:
    return resolve_path(settings.kingpin.audit_log, "kingpin/audit.jsonl")


def authorize(
    host: str,
    technique_id: str,
    settings: Settings,
    probe: MarkerProbe,
    *,
    run_id: str | None = None,
    this_machine: Iterable[str] | None = None,
) -> Clearance:
    """Run every check, audit the decision, and return a clearance or raise ``GuardRefusal``.

    The technique is checked first so a bad technique never triggers a remote probe.
    """
    operator = audit.current_operator()
    try:
        technique = check_technique(technique_id, settings)
        cleared = check_host(host, settings, probe, this_machine=this_machine)
    except GuardRefusal as refusal:
        audit.append(
            audit_log(settings),
            audit.AuditEntry(
                event="refused",
                operator=operator,
                host=host,
                technique_id=technique_id,
                run_id=run_id,
                detail=f"{refusal.code}: {refusal}",
            ),
        )
        raise
    audit.append(
        audit_log(settings),
        audit.AuditEntry(
            event="authorized",
            operator=operator,
            host=cleared.host,
            technique_id=technique_id,
            run_id=run_id,
            detail=f"marker via {cleared.marker}; kind {technique.kind}",
        ),
    )
    return Clearance(cleared, technique)
