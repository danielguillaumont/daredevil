from pathlib import Path
from typing import Any

import pytest
import yaml

from daredevil.config import Settings, detections_dir
from daredevil.detections.registry import (
    RegistryError,
    load_detections,
    validate_directory,
)

GOOD_REFERENCE = """
from daredevil.detections.context import DetectionContext
from daredevil.models import Finding


def detect(ctx: DetectionContext) -> list[Finding]:
    return [
        ctx.finding(host_id=e.host_id, first_seen=e.time, confidence=0.9, summary="hit")
        for e in ctx.source.events(ctx.start, ctx.end, event_ids=[1102])
    ]
"""


def make_detection(
    root: Path, det_id: str = "DD-900", slug: str = "test", **overrides: Any
) -> Path:
    folder = root / f"{det_id}-{slug}"
    folder.mkdir(parents=True)
    meta: dict[str, Any] = {
        "id": det_id,
        "name": "Test detection for the registry",
        "family": "erase",
        "module": "tripwire",
        "severity": "high",
        "attack": ["T1685.005"],
        "status": "experimental",
        "description": "A test detection that matches Security event 1102.",
        "data_sources": ["SecurityEvent (1102)"],
        "queries": {"sentinel": "sentinel.kql", "defender": None, "sigma": None},
        "reference": "reference.py",
        "kingpin": None,
        "false_positives": [{"description": "Admin clears log", "scenario": "baseline"}],
        "tests": {"true_positive": ["log_clear"]},
        "references": ["https://attack.mitre.org/techniques/T1685/005/"],
    }
    meta.update(overrides)
    (folder / "detection.yaml").write_text(yaml.safe_dump(meta), encoding="utf-8")
    (folder / "sentinel.kql").write_text("SecurityEvent | where EventID == 1102\n")
    (folder / "reference.py").write_text(GOOD_REFERENCE, encoding="utf-8")
    (folder / "README.md").write_text("# test\n")
    return folder


def test_valid_detection_loads(tmp_path: Path) -> None:
    make_detection(tmp_path, family=["kill", "silence"], module=["tripwire", "heartbeat"])
    (tmp_path / "not-a-detection").mkdir()
    [det] = load_detections(tmp_path)
    assert det.id == "DD-900"
    assert det.family == "kill"
    assert det.modules == ("tripwire", "heartbeat")
    assert det.module == "tripwire"
    assert det.path("sentinel.kql").is_file()
    assert callable(det.load_reference())


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"id": "DD-1"}, "does not match"),
        ({"severity": "urgent"}, "is not one of"),
        ({"attack": ["T15"]}, "does not match"),
        ({"family": "explode"}, "is not valid"),
        ({"references": ["http://insecure"]}, "does not match"),
        ({"false_positives": [{"description": "no scenario"}]}, "'scenario' is a required"),
        ({"surprise": True}, "Additional properties"),
    ],
)
def test_schema_violations(tmp_path: Path, override: dict[str, Any], message: str) -> None:
    make_detection(tmp_path, **override)
    detections, problems = validate_directory(tmp_path)
    assert detections == []
    assert any(message in p for p in problems), problems


def test_missing_files_and_folder_name(tmp_path: Path) -> None:
    folder = make_detection(tmp_path, queries={"sentinel": "sentinel.kql", "sigma": "sigma.yml"})
    (folder / "README.md").unlink()
    _, problems = validate_directory(tmp_path)
    assert any("sigma.yml" in p for p in problems)
    assert any("README.md" in p for p in problems)

    other = tmp_path / "second"
    make_detection(other, det_id="DD-901", slug="x")
    (other / "DD-901-x").rename(other / "DD-902-x")
    _, problems = validate_directory(other)
    assert any("must start with 'DD-901-'" in p for p in problems)


def test_duplicate_ids_and_strict_mode(tmp_path: Path) -> None:
    make_detection(tmp_path, slug="one")
    make_detection(tmp_path, slug="two")
    _, problems = validate_directory(tmp_path)
    assert any("duplicate id DD-900" in p for p in problems)
    with pytest.raises(RegistryError):
        load_detections(tmp_path)
    assert len(load_detections(tmp_path, strict=False)) == 2


def test_bad_yaml_and_missing_meta(tmp_path: Path) -> None:
    (tmp_path / "DD-910-broken").mkdir()
    (tmp_path / "DD-910-broken" / "detection.yaml").write_text("id: [unclosed\n")
    (tmp_path / "DD-911-empty").mkdir()
    _, problems = validate_directory(tmp_path)
    assert any("invalid YAML" in p for p in problems)
    assert any("missing detection.yaml" in p for p in problems)
    assert validate_directory(tmp_path / "nope")[1][0].startswith("detections directory not found")


def test_reference_without_detect_fails(tmp_path: Path) -> None:
    folder = make_detection(tmp_path, det_id="DD-920")
    (folder / "reference.py").write_text("x = 1\n")
    [det] = load_detections(tmp_path)
    with pytest.raises(ImportError, match="does not define detect"):
        det.load_reference()


def test_repository_detections_are_valid() -> None:
    """The real detection catalog must always validate (this is the CI schema check)."""
    _, problems = validate_directory(detections_dir(Settings()))
    assert problems == []


def test_revoked_attack_ids_are_rejected(tmp_path: Path) -> None:
    make_detection(tmp_path, attack=["T1070.001"])
    detections, problems = validate_directory(tmp_path)
    assert detections == []
    assert any("T1070.001 was revoked" in p and "use T1685.005" in p for p in problems), problems


def test_sigma_attack_tags_must_match_detection(tmp_path: Path) -> None:
    folder = make_detection(tmp_path, queries={"sentinel": "sentinel.kql", "sigma": "sigma.yml"})
    good = "title: A\ntags: [attack.defense-impairment, attack.t1685.005]\n"
    (folder / "sigma.yml").write_text(good + "---\n" + good, encoding="utf-8")
    assert validate_directory(tmp_path)[1] == []

    (folder / "sigma.yml").write_text(good + "---\ntitle: B\ntags: [attack.t1685]\n")
    problems = validate_directory(tmp_path)[1]
    assert len(problems) == 1
    assert "(B): ATT&CK tags ['T1685'] differ" in problems[0]

    (folder / "sigma.yml").write_text("title: [unclosed\n")
    assert "invalid YAML" in validate_directory(tmp_path)[1][0]


def test_sigma_d3fend_tags_are_refused(tmp_path: Path) -> None:
    folder = make_detection(tmp_path, queries={"sentinel": "sentinel.kql", "sigma": "sigma.yml"})
    rule = "title: A\ntags: [attack.t1685.005, d3fend.d3-pa]\n"
    (folder / "sigma.yml").write_text(rule, encoding="utf-8")
    problems = validate_directory(tmp_path)[1]
    assert any("d3fend tags are not supported offline (d3fend.d3-pa)" in p for p in problems)
