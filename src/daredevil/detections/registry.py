"""Load and validate detection folders under ``detections/``.

Each ``detections/DD-XXX-slug/`` folder holds a ``detection.yaml`` (validated against
``schema.json``), the queries it references and a ``reference.py`` exposing
``detect(ctx: DetectionContext) -> list[Finding]``.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections.abc import Callable, Sequence
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

import jsonschema
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from daredevil.attack import problems as attack_problems
from daredevil.models import Family, Finding, Module, Severity

if TYPE_CHECKING:
    from daredevil.detections.context import DetectionContext

SCHEMA_PATH = Path(__file__).with_name("schema.json")

DetectFn = Callable[["DetectionContext"], list[Finding]]


@cache
def load_schema() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


class FalsePositive(BaseModel):
    model_config = ConfigDict(frozen=True)

    description: str
    scenario: str


class Queries(BaseModel):
    model_config = ConfigDict(frozen=True)

    sentinel: str
    defender: str | None = None
    sigma: str | None = None


_DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$")


def _minutes(duration: str) -> int:
    """Minutes in an ISO 8601 duration of days, hours and minutes (P8D, PT15M, P1DT2H)."""
    match = _DURATION.match(duration)
    if not match or not any(match.groups()):
        raise ValueError(f"unsupported duration {duration!r}")
    days, hours, minutes = (int(g or 0) for g in match.groups())
    return days * 1440 + hours * 60 + minutes


class SentinelRule(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: str = "Scheduled"
    frequency: str = "PT15M"
    period: str = "PT1H"
    entity_host_column: str = "Computer"

    @model_validator(mode="after")
    def _sentinel_limits(self) -> SentinelRule:
        # Sentinel rejects a scheduled rule that looks back 2 days or more but runs more
        # often than hourly ("queryPeriod greater than or equal to 2 days ...").
        if _minutes(self.period) >= 2 * 1440 and _minutes(self.frequency) < 60:
            raise ValueError(
                f"period {self.period} is 2 days or more, so Sentinel needs a frequency of"
                f" at least PT1H (got {self.frequency})"
            )
        return self


class DetectionTests(BaseModel):
    model_config = ConfigDict(frozen=True)

    true_positive: tuple[str, ...]


class Detection(BaseModel):
    """A validated detection folder."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    families: tuple[Family, ...]
    modules: tuple[Module, ...]
    severity: Severity
    attack: tuple[str, ...]
    status: str
    description: str
    data_sources: tuple[str, ...]
    requires: tuple[str, ...] = ()
    edr_scope: Literal["any", "defender"] = "any"
    queries: Queries
    sentinel_rule: SentinelRule = Field(default_factory=SentinelRule)
    reference: str
    kingpin: str | None
    false_positives: tuple[FalsePositive, ...]
    tests: DetectionTests
    references: tuple[str, ...]
    folder: Path

    @property
    def family(self) -> Family:
        return self.families[0]

    @property
    def module(self) -> Module:
        return self.modules[0]

    def path(self, relative: str) -> Path:
        return self.folder / relative

    def load_reference(self) -> DetectFn:
        return _import_detect(self.path(self.reference), self.id)


@cache
def _import_detect(path: Path, detection_id: str) -> DetectFn:
    module_name = "daredevil_detection_" + detection_id.replace("-", "_").lower()
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    detect = getattr(module, "detect", None)
    if not callable(detect):
        raise ImportError(f"{path} does not define detect(ctx)")
    return cast(DetectFn, detect)


def _as_tuple(value: Any) -> tuple[Any, ...]:
    return tuple(value) if isinstance(value, list) else (value,)


class RegistryError(ValueError):
    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = list(problems)


TECHNIQUE_TAG = re.compile(r"attack\.t\d{4}(\.\d{3})?")
D3FEND_TAG = re.compile(r"d3fend\.")


def _sigma_tag_problems(folder: Path, raw: dict[str, Any]) -> list[str]:
    """Every Sigma rule's ATT&CK technique tags must equal detection.yaml ``attack``."""
    sigma_name = raw["queries"].get("sigma")
    if not sigma_name:
        return []
    try:
        rules = list(yaml.safe_load_all((folder / sigma_name).read_text(encoding="utf-8")))
    except yaml.YAMLError as exc:
        return [f"{folder.name}: {sigma_name}: invalid YAML: {exc}"]
    expected = set(raw["attack"])
    problems: list[str] = []
    for rule in rules:
        tags = rule.get("tags", []) if isinstance(rule, dict) else []
        problems.extend(
            f"{folder.name}: {sigma_name}: d3fend tags are not supported offline ({t})"
            for t in tags
            if D3FEND_TAG.match(str(t))
        )
        tagged = {
            t.removeprefix("attack.").upper() for t in tags if TECHNIQUE_TAG.fullmatch(str(t))
        }
        if tagged != expected:
            title = rule.get("title", "?") if isinstance(rule, dict) else "?"
            problems.append(
                f"{folder.name}: {sigma_name} ({title}): ATT&CK tags {sorted(tagged)} differ "
                f"from detection.yaml attack {sorted(expected)}"
            )
    return problems


def validate_folder(folder: Path) -> tuple[Detection | None, list[str]]:
    """Validate one detection folder. Returns the detection (if valid) and any problems."""
    problems: list[str] = []
    meta_path = folder / "detection.yaml"
    if not meta_path.is_file():
        return None, [f"{folder.name}: missing detection.yaml"]
    try:
        raw = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return None, [f"{folder.name}: invalid YAML: {exc}"]
    validator = jsonschema.Draft202012Validator(load_schema())
    for error in sorted(validator.iter_errors(raw), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in error.path) or "(root)"
        problems.append(f"{folder.name}: {where}: {error.message}")
    if problems:
        return None, problems

    if not folder.name.startswith(raw["id"] + "-"):
        problems.append(f"{folder.name}: folder name must start with '{raw['id']}-'")
    referenced = [raw["reference"], *(v for v in raw["queries"].values() if v)]
    if raw.get("kingpin"):
        referenced.append(raw["kingpin"])
    referenced.append("README.md")
    problems.extend(
        f"{folder.name}: referenced file not found: {name}"
        for name in referenced
        if not (folder / name).is_file()
    )
    if problems:
        return None, problems
    problems.extend(f"{folder.name}: attack: {p}" for p in attack_problems(raw["attack"]))
    problems.extend(_sigma_tag_problems(folder, raw))
    if problems:
        return None, problems

    data = dict(raw)
    data["families"] = _as_tuple(data.pop("family"))
    data["modules"] = _as_tuple(data.pop("module"))
    data["folder"] = folder
    return Detection.model_validate(data), []


def load_detections(directory: Path, *, strict: bool = True) -> list[Detection]:
    """Load every ``DD-*`` folder. With ``strict``, raise ``RegistryError`` on any problem."""
    detections, problems = validate_directory(directory)
    if problems and strict:
        raise RegistryError(problems)
    return detections


def validate_directory(directory: Path) -> tuple[list[Detection], list[str]]:
    detections: list[Detection] = []
    problems: list[str] = []
    if not directory.is_dir():
        return [], [f"detections directory not found: {directory}"]
    for folder in sorted(p for p in directory.iterdir() if p.is_dir()):
        if not folder.name.startswith("DD-"):
            continue
        detection, folder_problems = validate_folder(folder)
        problems.extend(folder_problems)
        if detection is not None:
            detections.append(detection)
    seen: dict[str, str] = {}
    for detection in detections:
        if detection.id in seen:
            problems.append(
                f"duplicate id {detection.id} in {seen[detection.id]} and {detection.folder.name}"
            )
        seen[detection.id] = detection.folder.name
    return detections, problems
