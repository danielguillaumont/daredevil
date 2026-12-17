"""Kingpin catalog: technique folders under ``lab/emulations`` and per-detection ``kingpin.yaml``.

A technique folder holds ``technique.yaml`` plus either ``emulate.ps1`` + ``revert.ps1``
(kind ``script`` or ``atomic``) or ``replay.jsonl`` (kind ``replay``: recorded telemetry is
injected instead of touching a host).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

TECHNIQUE_ID = re.compile(r"^KP-[A-Z]+-[A-Z0-9]+$")
TechniqueKind = Literal["script", "atomic", "replay"]


class CatalogError(ValueError):
    """A technique or kingpin.yaml file is malformed."""


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AtomicRef(_Strict):
    """An Atomic Red Team test used instead of a custom emulate script."""

    technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    guid: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TechniqueSpec(_Strict):
    id: str
    name: str
    emulates: str
    kind: TechniqueKind = "script"
    attack: tuple[str, ...]
    detections: tuple[str, ...]
    requires: tuple[str, ...] = ()
    atomic: AtomicRef | None = None
    revert: str = Field(description="What revert.ps1 restores, in one sentence.")

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not TECHNIQUE_ID.match(value):
            raise ValueError(f"technique id {value!r} must look like KP-FAMILY-NAME")
        return value


class Expectation(_Strict):
    detection: str = Field(pattern=r"^DD-\d{3}$")
    alert_name: str
    timeout_s: int = Field(gt=0)
    entity: str | None = Field(
        default=None,
        description="Entity the alert names when it is not the host (DD-015: an Azure resource).",
    )


class OfflineProof(_Strict):
    scenario: str


class KingpinTest(_Strict):
    """Contents of ``detections/DD-XXX-*/kingpin.yaml``."""

    technique: str
    host: str
    expect: Expectation
    offline: OfflineProof | None = None

    @field_validator("technique")
    @classmethod
    def _technique(cls, value: str) -> str:
        if not TECHNIQUE_ID.match(value):
            raise ValueError(f"technique id {value!r} must look like KP-FAMILY-NAME")
        return value


def _load_yaml(path: Path) -> object:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise CatalogError(f"{path}: {exc}") from exc


def load_technique(folder: Path) -> TechniqueSpec:
    raw = _load_yaml(folder / "technique.yaml")
    try:
        spec = TechniqueSpec.model_validate(raw)
    except ValidationError as exc:
        raise CatalogError(f"{folder / 'technique.yaml'}: {exc}") from exc
    if spec.id != folder.name:
        raise CatalogError(f"{folder}: technique.yaml id {spec.id} does not match folder name")
    return spec


def technique_folders(emulations_dir: Path) -> dict[str, Path]:
    if not emulations_dir.is_dir():
        return {}
    return {
        p.name: p
        for p in sorted(emulations_dir.iterdir())
        if p.is_dir() and TECHNIQUE_ID.match(p.name)
    }


def load_kingpin_test(path: Path) -> KingpinTest:
    try:
        return KingpinTest.model_validate(_load_yaml(path))
    except ValidationError as exc:
        raise CatalogError(f"{path}: {exc}") from exc
