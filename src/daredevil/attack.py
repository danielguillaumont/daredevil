"""MITRE ATT&CK lookups from the offline snapshot in ``data/attack.json`` (ADR 0010).

Detections use current Enterprise ATT&CK IDs. Microsoft Sentinel's analytics-rule schema
still documents the ATT&CK v16 tactic list, so :func:`sentinel_techniques` and
:func:`sentinel_tactics` translate current IDs back to the pre-v18 parents they replaced.
Refresh the snapshot with ``scripts/update_attack_snapshot.py``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from functools import cache
from importlib import resources
from typing import Any

# Sentinel tactic names (PascalCase) for ATT&CK tactic short names.
SENTINEL_TACTICS: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "ResourceDevelopment",
    "initial-access": "InitialAccess",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "PrivilegeEscalation",
    # VERIFY-IN-LAB: Sentinel has no DefenseImpairment / Stealth tactic yet (Learn lists v16).
    "defense-impairment": "DefenseEvasion",
    "stealth": "DefenseEvasion",
    "credential-access": "CredentialAccess",
    "discovery": "Discovery",
    "lateral-movement": "LateralMovement",
    "collection": "Collection",
    "command-and-control": "CommandAndControl",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

# New techniques with no revoked predecessor: closest ATT&CK v16 parent for Sentinel.
SENTINEL_FALLBACK: dict[str, str] = {"T1687": "T1562"}
# Newest parent technique in ATT&CK v16, the schema Sentinel validates against. Only techniques
# numbered above it need translating; older ones (T1543, T1518, ...) Sentinel knows as they are,
# and translating them to the IDs they once replaced (T1050, T1063) makes Sentinel reject the rule.
SENTINEL_NEWEST_KNOWN = "T1667"


@cache
def snapshot() -> dict[str, Any]:
    text = resources.files("daredevil.data").joinpath("attack.json").read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def version() -> str:
    return str(snapshot()["version"])


def name(technique: str) -> str | None:
    entry = snapshot()["techniques"].get(technique)
    return str(entry["name"]) if entry else None


def problems(techniques: Iterable[str]) -> list[str]:
    """Why each ID is not a current ATT&CK technique ('' list when all are fine)."""
    out = []
    techs, revoked = snapshot()["techniques"], snapshot()["revoked"]
    for t in techniques:
        if t in techs:
            continue
        if t in revoked:
            out.append(f"{t} was revoked in ATT&CK {version()}; use {revoked[t]}")
        else:
            out.append(f"{t} is not an ATT&CK {version()} technique")
    return out


@cache
def _legacy_parents() -> dict[str, str]:
    """Current technique -> parent ID of the newest technique it replaced.

    Several old IDs can point at one new technique (T1054 -> ... -> T1685, T1562.001 -> T1685).
    ATT&CK numbers grow over time, so the highest-numbered predecessor is the one Sentinel's
    v16 schema knows.
    """
    legacy: dict[str, str] = {}
    for old, new in snapshot()["revoked"].items():
        parent = old.split(".")[0]
        if parent > legacy.get(new, ""):
            legacy[new] = parent
    return legacy


def sentinel_techniques(techniques: Sequence[str]) -> list[str]:
    """Parent technique IDs Sentinel's ATT&CK v16 schema knows."""
    legacy = _legacy_parents()
    out: set[str] = set()
    for t in techniques:
        parent = t.split(".")[0]
        if parent <= SENTINEL_NEWEST_KNOWN:
            out.add(parent)
            continue
        out.add(legacy.get(t) or legacy.get(parent) or SENTINEL_FALLBACK.get(parent) or parent)
    return sorted(out)


def sentinel_tactics(techniques: Sequence[str]) -> list[str]:
    techs = snapshot()["techniques"]
    found: list[str] = []
    for t in techniques:
        entry = techs.get(t) or techs.get(t.split(".")[0]) or {"tactics": []}
        for tactic in entry["tactics"]:
            mapped = SENTINEL_TACTICS.get(tactic)
            if mapped and mapped not in found:
                found.append(mapped)
    return found
