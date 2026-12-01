"""Scenario tests: every detection against every fixture scenario (BUILD_PLAN §10).

* Each detection's ``tests.true_positive`` scenarios must produce the findings their manifest
  ``expect`` lists for that detection.
* Each listed false positive's scenario must produce no finding from that detection.
* In every scenario, built detections may only produce findings the manifest expects, and
  nothing listed in ``expect_absent``. This is the strict guard against noisy rules.
"""

from __future__ import annotations

from datetime import timedelta
from functools import cache
from pathlib import Path

import pytest

from daredevil.config import Settings, detections_dir, fixtures_dir
from daredevil.detections.registry import Detection, load_detections
from daredevil.detections.runner import HuntResult, hunt_window, run_detections
from daredevil.models import SEVERITY_ORDER
from daredevil.sources import FixtureSource
from daredevil.sources.fixture import load_manifest

SETTINGS = Settings()
DETECTIONS = load_detections(detections_dir(SETTINGS))
FIXTURES = fixtures_dir(SETTINGS)
SCENARIOS = sorted(p.name for p in FIXTURES.iterdir() if (p / "manifest.yaml").is_file())


@cache
def hunt(scenario: str) -> HuntResult:
    source = FixtureSource(FIXTURES / scenario)
    start, end = hunt_window(source, timedelta(hours=source.manifest.hunt_hours))
    return run_detections(source, SETTINGS, DETECTIONS, start, end, raise_errors=True)


def _scenario_path(name: str) -> Path:
    path = FIXTURES / name
    assert (path / "manifest.yaml").is_file(), f"scenario {name!r} not found in {FIXTURES}"
    return path


TP_CASES = [(d, s) for d in DETECTIONS for s in d.tests.true_positive]
FP_CASES = [(d, fp.scenario) for d in DETECTIONS for fp in d.false_positives]


@pytest.mark.parametrize(("detection", "scenario"), TP_CASES, ids=lambda x: getattr(x, "id", x))
def test_true_positive(detection: Detection, scenario: str) -> None:
    manifest = load_manifest(_scenario_path(scenario))
    wanted = [e for e in manifest.expect if e.detection == detection.id]
    assert wanted, f"{scenario} manifest has no expectation for {detection.id}"
    findings = [f for f in hunt(scenario).findings if f.detection_id == detection.id]
    for expected in wanted:
        hits = [f for f in findings if f.host_id == expected.host]
        assert hits, f"{detection.id} did not fire on {expected.host} in {scenario}"
        if expected.min_severity:
            best = max(SEVERITY_ORDER[f.severity] for f in hits)
            assert best >= SEVERITY_ORDER[expected.min_severity], (
                f"{detection.id} severity below {expected.min_severity} in {scenario}"
            )


@pytest.mark.parametrize(("detection", "scenario"), FP_CASES, ids=lambda x: getattr(x, "id", x))
def test_false_positive_stays_quiet(detection: Detection, scenario: str) -> None:
    _scenario_path(scenario)
    noisy = [f for f in hunt(scenario).findings if f.detection_id == detection.id]
    assert noisy == [], f"{detection.id} fired on false-positive scenario {scenario}: {noisy}"


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_scenario_has_no_unexpected_findings(scenario: str) -> None:
    manifest = load_manifest(FIXTURES / scenario)
    expected = {(e.detection, e.host) for e in manifest.expect}
    findings = hunt(scenario).findings
    unexpected = [f for f in findings if (f.detection_id, f.host_id) not in expected]
    assert unexpected == [], [
        f"{f.detection_id} on {f.host_id} at {f.first_seen}: {f.summary}" for f in unexpected
    ]
    banned = set(manifest.expect_absent)
    if "*" in banned:
        assert findings == []
    assert not [f for f in findings if f.detection_id in banned]


def test_every_listed_scenario_exists() -> None:
    for name in {s for _, s in TP_CASES} | {s for _, s in FP_CASES}:
        _scenario_path(name)
