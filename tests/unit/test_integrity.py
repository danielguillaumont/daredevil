"""``daredevil verify``: the content manifest catches a changed, added or removed file."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil import integrity
from daredevil.cli import app
from daredevil.config import Settings, detections_dir


def test_committed_manifest_is_current() -> None:
    report = integrity.check(Settings())
    assert report.ok, (report.changed, report.added, report.removed)


@pytest.fixture
def copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "detections"
    shutil.copytree(detections_dir(Settings()), target)
    monkeypatch.setenv("DAREDEVIL_PATHS__DETECTIONS", str(target))
    return target


def test_verify_reports_every_kind_of_drift(copy: Path) -> None:
    cli = CliRunner()
    assert cli.invoke(app, ["verify", "--write"]).exit_code == 0
    assert cli.invoke(app, ["verify"]).exit_code == 0

    kql = copy / "DD-001-blinded-host" / "sentinel.kql"
    kql.write_text(kql.read_text(encoding="utf-8") + "| where false\n", encoding="utf-8")
    (copy / "DD-002-heartbeat-gap" / "README.md").unlink()
    (copy / "DD-003-wfp-security-filter" / "extra.kql").write_text("x", encoding="utf-8")
    result = cli.invoke(app, ["verify"])
    assert result.exit_code == 1
    for text in ("changed", "DD-001-blinded-host/sentinel.kql", "missing", "not in manifest"):
        assert text in result.output

    (copy / integrity.MANIFEST_NAME).unlink()
    missing = cli.invoke(app, ["verify"])
    assert missing.exit_code == 1
    assert "no manifest" in missing.output


def test_crlf_checkouts_verify_the_same(copy: Path) -> None:
    settings = Settings(paths={"detections": copy})
    integrity.write(settings)
    readme = copy / "DD-001-blinded-host" / "README.md"
    readme.write_bytes(readme.read_bytes().replace(b"\n", b"\r\n"))
    assert integrity.check(settings).ok
