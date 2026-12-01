"""Bicep generation and the deploy command. The Azure CLI is always mocked."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil import deploy as dep
from daredevil.cli import app
from daredevil.config import Settings, detections_dir, project_root
from daredevil.detections.registry import load_detections
from tests.unit.test_registry import make_detection

DETECTIONS = load_detections(detections_dir(Settings()))


def test_committed_rules_bicep_is_current() -> None:
    committed = (project_root() / "deploy" / dep.RULES_FILE).read_text(encoding="utf-8")
    assert committed == dep.render_rules_bicep(DETECTIONS), (
        "deploy/rules/analytics-rules.bicep is stale: run `daredevil deploy sentinel --what-if`"
    )


def test_rules_render_metadata() -> None:
    text = dep.render_rules_bicep(DETECTIONS)
    assert text.count("Microsoft.SecurityInsights/alertRules@") == len(DETECTIONS)
    for detection in DETECTIONS:
        assert f"Daredevil {detection.id} " in text
        assert dep.rule_guid(detection.id) in text
    assert "'DefenseEvasion'" in text
    assert f"output ruleCount int = {len(DETECTIONS)}" in text


def test_helpers() -> None:
    assert dep.rule_guid("DD-001") == dep.rule_guid("DD-001") != dep.rule_guid("DD-002")
    # Current ATT&CK IDs translate to Sentinel's v16 tactics and parents (ADR 0010).
    assert dep.tactics_for(["T1685", "T1068", "T1685.005", "T9999"]) == [
        "DefenseEvasion",
        "PrivilegeEscalation",
    ]
    assert dep.techniques_for(["T1685", "T1685.001", "T1685.005", "T1489"]) == [
        "T1070",
        "T1489",
        "T1562",
    ]
    assert dep._bicep_string("it's\nok\\") == "'it\\'s\\nok\\\\'"
    with pytest.raises(ValueError, match="multi-line"):
        dep._bicep_multiline("a ''' b")


def test_nrt_rules_skip_schedule(tmp_path: Path) -> None:
    folder = make_detection(tmp_path, sentinel_rule={"kind": "NRT"})
    [det] = load_detections(folder.parent)
    text = dep.render_rule(det)
    assert "kind: 'NRT'" in text
    assert "queryFrequency" not in text


class FakeAz:
    def __init__(self, fail_on: str | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail_on = fail_on

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        code = 1 if self.fail_on and self.fail_on in args else 0
        return subprocess.CompletedProcess(list(args), code, stdout="out", stderr="")


def test_az_wrappers_build_expected_commands(tmp_path: Path) -> None:
    fake = FakeAz()
    main = tmp_path / "main.bicep"
    assert dep.bicep_build(main, runner=fake).ok
    assert dep.what_if(main, "rg-lab", "ws-lab", runner=fake).ok
    assert dep.deploy(main, "rg-lab", "ws-lab", enable_rules=True, runner=fake).ok
    build, preview, create = fake.calls
    assert build[1:4] == ["bicep", "build", "--file"]
    assert "what-if" in preview
    assert "create" in create
    assert "rulesEnabled=true" in create
    failing = FakeAz(fail_on="build")
    assert not dep.bicep_build(main, runner=failing).ok


@pytest.fixture
def rules_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point generation at a temp copy so CLI tests never rewrite the committed file."""
    deploy_dir = tmp_path / "deploy"
    deploy_dir.mkdir()
    monkeypatch.setattr("daredevil.cli.project_root", lambda: tmp_path)
    return deploy_dir


def _patch_az(monkeypatch: pytest.MonkeyPatch, fake: FakeAz, available: bool = True) -> None:
    monkeypatch.setattr(dep, "az_available", lambda: available)
    monkeypatch.setattr(dep, "_default_runner", fake)


def test_cli_offline_what_if(rules_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAz()
    _patch_az(monkeypatch, fake)
    result = CliRunner().invoke(app, ["deploy", "sentinel", "--what-if"])
    assert result.exit_code == 0, result.output
    assert "Offline what-if" in result.output
    assert (rules_dir / dep.RULES_FILE).is_file()
    assert len(fake.calls) == 1  # bicep build only


def test_cli_azure_what_if_and_deploy(rules_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAz()
    _patch_az(monkeypatch, fake)
    runner = CliRunner()
    preview = runner.invoke(app, ["deploy", "sentinel", "--what-if", "-g", "rg", "-w", "ws"])
    assert preview.exit_code == 0
    assert any("what-if" in c for c in fake.calls[-1])
    created = runner.invoke(app, ["deploy", "sentinel", "-g", "rg", "-w", "ws"])
    assert created.exit_code == 0
    assert any("create" in c for c in fake.calls[-1])
    missing = runner.invoke(app, ["deploy", "sentinel"])
    assert missing.exit_code == 2


def test_cli_failures(rules_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_az(monkeypatch, FakeAz(fail_on="build"))
    assert CliRunner().invoke(app, ["deploy", "sentinel", "--what-if"]).exit_code == 1
    _patch_az(monkeypatch, FakeAz(fail_on="create"))
    assert CliRunner().invoke(app, ["deploy", "sentinel", "-g", "rg", "-w", "ws"]).exit_code == 1
    _patch_az(monkeypatch, FakeAz(), available=False)
    no_az = CliRunner().invoke(app, ["deploy", "sentinel", "--what-if"])
    assert no_az.exit_code == 0
    assert "LIVE-PENDING" in no_az.output
    assert CliRunner().invoke(app, ["deploy", "sentinel", "-g", "rg", "-w", "ws"]).exit_code == 2
