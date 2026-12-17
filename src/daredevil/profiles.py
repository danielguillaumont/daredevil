"""EDR vendor profiles (v10): which product is the EDR, and which detections apply.

A Defender-only estate and a Falcon estate share the Windows event log, Sysmon, network, DNS and
identity senses; they differ in what the EDR sense is and in the detections that read Defender
itself (``edr_scope: defender``). A profile captures exactly that difference.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from daredevil.config import Settings
from daredevil.detections.registry import Detection
from daredevil.products import Catalog, Product, load_catalog

PROFILES_FILE = Path(__file__).parent / "data" / "profiles.yaml"


class EdrProfile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    products: tuple[str, ...]
    defender: bool
    mapping: str = "ecs"
    notes: str = ""

    def applies(self, detection: Detection) -> bool:
        """True when the detection runs under this profile."""
        return detection.edr_scope == "any" or self.defender

    def edr_products(self, catalog: Catalog) -> list[Product]:
        return [p for p in catalog.products if p.id in self.products]


class _Profiles(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    profiles: tuple[EdrProfile, ...]


class UnknownProfileError(ValueError):
    """``edr.profile`` names no profile."""


@cache
def load_profiles(path: Path = PROFILES_FILE) -> dict[str, EdrProfile]:
    data = _Profiles.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    return {p.id: p for p in data.profiles}


def active_profile(settings: Settings) -> EdrProfile:
    profiles = load_profiles()
    try:
        return profiles[settings.edr.profile]
    except KeyError:
        known = ", ".join(sorted(profiles))
        raise UnknownProfileError(
            f"unknown edr.profile {settings.edr.profile!r} (known: {known})"
        ) from None


def split(
    detections: Iterable[Detection], profile: EdrProfile
) -> tuple[list[Detection], list[Detection]]:
    """(detections that run, detections skipped) under ``profile``."""
    run: list[Detection] = []
    skipped: list[Detection] = []
    for d in detections:
        (run if profile.applies(d) else skipped).append(d)
    return run, skipped


def check_catalog(profiles: Sequence[EdrProfile] | None = None) -> list[str]:
    """Problems: a profile naming a product the catalog doesn't have."""
    catalog = load_catalog()
    ids = {p.id for p in catalog.products}
    return [
        f"profile {prof.id}: unknown product {pid}"
        for prof in (profiles if profiles is not None else list(load_profiles().values()))
        for pid in prof.products
        if pid not in ids
    ]
