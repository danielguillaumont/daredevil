"""``daredevil export sigma``: pySigma validation and export."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import Settings, detections_dir
from daredevil.detections.registry import load_detections
from daredevil.sigma_export import check_rule_text, export
from tests.unit.test_registry import make_detection

GOOD = """title: Test Rule For Export
id: 2b5b8c7e-8d1e-4a7a-9a55-6f0e9c0f1a11
status: experimental
description: A test rule.
author: Daniel Guillaumont
date: 2026-12-01
tags:
  - attack.defense-impairment
  - attack.t1685.005
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
level: high
"""


def test_every_repository_rule_passes_pysigma() -> None:
    detections = load_detections(detections_dir(Settings()))
    report = export(detections, None, check_only=True)
    assert report.problems == []
    assert report.rules >= 10  # DD-009 holds two rules
    # Baseline and cross-sense logic (Heartbeat, Echolocation) does not fit Sigma.
    assert report.skipped == [d.id for d in detections if not d.queries.sigma]
    assert "DD-002" in report.skipped
    assert report.exported == []


def test_parse_errors_and_validator_issues_are_reported() -> None:
    assert check_rule_text(GOOD, "x") == (1, [])

    bad_modifier = GOOD.replace("EventID: 1102", "EventID|nosuchmodifier: 1102")
    _, problems = check_rule_text(bad_modifier, "x")
    assert problems
    assert "nosuchmodifier" in " ".join(problems)

    dangling = GOOD.replace(
        "  condition: selection", "  other:\n    EventID: 1\n  condition: selection"
    )
    _, problems = check_rule_text(dangling, "x")
    assert any("DanglingDetection" in p for p in problems), problems

    _, problems = check_rule_text("title: [unclosed\n", "x")
    assert problems


def test_export_writes_named_files_and_skips_broken_rules(tmp_path: Path) -> None:
    good = make_detection(
        tmp_path / "dets", queries={"sentinel": "sentinel.kql", "sigma": "sigma.yml"}
    )
    (good / "sigma.yml").write_text(GOOD, encoding="utf-8")
    broken = make_detection(
        tmp_path / "dets",
        det_id="DD-901",
        slug="broken",
        queries={"sentinel": "sentinel.kql", "sigma": "sigma.yml"},
    )
    (broken / "sigma.yml").write_text(GOOD.replace("EventID:", "EventID|bogus:"), encoding="utf-8")
    detections = load_detections(tmp_path / "dets")

    report = export(detections, tmp_path / "out")
    assert [p.name for p in report.exported] == ["DD-900-test.yml"]
    assert (tmp_path / "out" / "DD-900-test.yml").read_text(encoding="utf-8") == GOOD
    assert len(report.problems) == 1
    assert report.problems[0].startswith("DD-901/sigma.yml")


def test_cli_check_and_export(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["export", "sigma", "--check"])
    assert result.exit_code == 0, result.output
    assert "0 problem(s)" in result.output
    assert not (tmp_path / "out").exists()

    result = runner.invoke(app, ["export", "sigma", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "out" / "DD-009-log-cleared.yml").is_file()
