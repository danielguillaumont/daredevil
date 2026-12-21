from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import Settings
from daredevil.doctor import run_doctor, workspace_mode


class Runner:
    def __init__(self, tables: list[str], channels: list[dict[str, Any]]) -> None:
        self.tables = tables
        self.channels = channels

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if "distinct Table" in query:
            return [{"Table": t} for t in self.tables]
        return self.channels


class Broken:
    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        raise PermissionError("no access to workspace")


def _by_name(checks: list[Any]) -> dict[str, Any]:
    return {c.name: c for c in checks}


@pytest.mark.parametrize(
    ("tables", "mode"),
    [({"DeviceInfo", "Event"}, "p2"), ({"SecurityEvent"}, "eventlog-only"), (set(), "none")],
)
def test_workspace_mode(tables: set[str], mode: str) -> None:
    assert workspace_mode(tables) == mode


def test_offline_doctor_skips_live_and_lab() -> None:
    checks = _by_name(run_doctor(Settings()))
    assert checks["detections"].status == "ok"
    assert checks["offline fixtures"].status == "ok"
    assert checks["live workspace"].status == "skip"
    assert checks["lab hosts"].status == "skip"


def test_live_doctor_reports_mode_tables_and_dcrs() -> None:
    runner = Runner(
        ["DeviceInfo", "DeviceEvents", "SecurityEvent", "Event", "Heartbeat"],
        [{"EventLog": "Microsoft-Windows-Windows Defender/Operational", "Source": "x"}],
    )
    checks = _by_name(run_doctor(Settings(live={"workspace_id": "ws"}), runner=runner))
    assert checks["live workspace"].status == "ok"
    assert checks["workspace mode"].detail.startswith("p2")
    assert checks["table SigninLogs"].status == "warn"
    assert checks["DCR: Defender Operational"].status == "ok"
    assert checks["DCR: Sysmon"].status == "warn"

    eventlog_only = Runner(["SecurityEvent"], [])
    checks = _by_name(run_doctor(Settings(live={"workspace_id": "ws"}), runner=eventlog_only))
    assert checks["workspace mode"].status == "warn"
    assert checks["workspace mode"].detail.startswith("eventlog-only")


def test_live_doctor_reports_failure() -> None:
    checks = _by_name(run_doctor(Settings(live={"workspace_id": "ws"}), runner=Broken()))
    assert checks["live workspace"].status == "fail"
    assert "PermissionError" in checks["live workspace"].detail


def test_lab_reachability_uses_tcp_only() -> None:
    attempts: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], timeout: float) -> object:
        attempts.append(address)
        if address == ("WIN11-LAB-01", 5985):
            return True
        raise OSError("refused")

    settings = Settings(kingpin={"allowed_hosts": ["WIN11-LAB-01", "WIN11-LAB-02"]})
    checks = _by_name(run_doctor(settings, connect=connect))
    assert checks["lab WIN11-LAB-01"].status == "ok"
    assert checks["lab WIN11-LAB-02"].status == "warn"
    assert ("WIN11-LAB-02", 5986) in attempts


def test_doctor_flags_bad_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAREDEVIL_CONFIG", str(tmp_path / "missing.yaml"))
    checks = _by_name(run_doctor(Settings(), offline=tmp_path / "nope"))
    assert checks["config"].status == "fail"
    assert checks["offline fixtures"].status == "fail"
    assert CliRunner().invoke(app, ["doctor"]).exit_code == 1


def test_doctor_cli_ok_and_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "daredevil.yaml"
    cfg.write_text("hunt:\n  since_hours: 12\n", encoding="utf-8")
    monkeypatch.setenv("DAREDEVIL_CONFIG", str(cfg))
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "daredevil.yaml" in result.output


def test_lab_reachability_uses_the_configured_address() -> None:
    seen: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], timeout: float) -> object:
        seen.append(address)
        return True

    settings = Settings.model_validate(
        {
            "kingpin": {
                "allowed_hosts": ["SRV22-LAB-01"],
                "addresses": {"srv22-lab-01": "203.0.113.7"},
            }
        }
    )
    checks = _by_name(run_doctor(settings, connect=connect))
    assert checks["lab SRV22-LAB-01"].status == "ok"
    assert seen == [("203.0.113.7", 5986)]
