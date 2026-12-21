from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import Settings, detections_dir, project_root
from daredevil.detections.registry import load_detections
from daredevil.kingpin import catalog
from daredevil.kingpin.probes import RemotingMarkerProbe
from daredevil.models import Host
from daredevil.sources import FixtureSource

EMULATIONS = project_root() / "lab" / "emulations"
PHASE_1 = {"KP-DECEIVE-RTP", "KP-ERASE-LOG"}
PHASE_2 = {
    "KP-SILENCE-WFP",
    "KP-DECEIVE-TAMPER",
    "KP-DECEIVE-WSC",
    "KP-KILL-SVC",
    "KP-ERASE-AUDIT",
    "KP-ERASE-SYSMON",
    "KP-SILENCE-DNS",
}
PHASE_3 = {"KP-KILL-DRIVER", "KP-ERASE-ETW"}


def test_every_technique_folder_is_valid() -> None:
    folders = catalog.technique_folders(EMULATIONS)
    assert set(folders) >= PHASE_1 | PHASE_2 | PHASE_3
    for folder in folders.values():
        spec = catalog.load_technique(folder)
        assert spec.detections
        assert spec.revert
        if spec.kind == "replay":
            rows = [
                json.loads(line)
                for line in (folder / "replay.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            assert rows, spec.id
            assert all(r["DaredevilReplay"] is True and r["offset_s"] >= 0 for r in rows)
            assert not (folder / "emulate.ps1").exists()
        else:
            assert (folder / "emulate.ps1").is_file(), spec.id
            assert (folder / "revert.ps1").is_file(), spec.id


def test_every_detection_kingpin_yaml_parses_and_agrees() -> None:
    detections = load_detections(detections_dir(Settings()))
    techniques = {
        tid: catalog.load_technique(folder)
        for tid, folder in catalog.technique_folders(EMULATIONS).items()
    }
    for det in detections:
        assert det.kingpin, det.id
        test = catalog.load_kingpin_test(det.path(det.kingpin))
        assert test.expect.detection == det.id
        assert test.expect.alert_name.startswith(f"Daredevil {det.id} ")
        assert test.technique in techniques, f"{det.id}: {test.technique} has no folder"
        assert det.id in techniques[test.technique].detections
        if test.offline:
            assert test.offline.scenario in det.tests.true_positive


def test_catalog_errors(tmp_path: Path) -> None:
    assert catalog.technique_folders(tmp_path / "missing") == {}
    folder = tmp_path / "KP-BAD-ONE"
    folder.mkdir()
    (folder / "technique.yaml").write_text("id: [unclosed", encoding="utf-8")
    with pytest.raises(catalog.CatalogError):
        catalog.load_technique(folder)
    (folder / "technique.yaml").write_text("id: bad\n", encoding="utf-8")
    with pytest.raises(catalog.CatalogError):
        catalog.load_technique(folder)
    bad = tmp_path / "kingpin.yaml"
    bad.write_text("technique: nope\nhost: x\nexpect: {}\n", encoding="utf-8")
    with pytest.raises(catalog.CatalogError):
        catalog.load_kingpin_test(bad)


class FakePowerShell:
    def __init__(self, stdout: str, code: int = 0) -> None:
        self.stdout = stdout
        self.code = code
        self.env: Mapping[str, str] = {}
        self.argv: list[str] = []

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str]
    ) -> subprocess.CompletedProcess[str]:
        self.argv = list(argv)
        self.env = env
        return subprocess.CompletedProcess(argv, self.code, stdout=self.stdout, stderr="denied")


@pytest.mark.parametrize(("stdout", "value"), [("1\n", 1), ("absent\n", None), ("weird", None)])
def test_remoting_probe_parses_marker(stdout: str, value: int | None) -> None:
    fake = FakePowerShell(stdout)
    assert RemotingMarkerProbe(runner=fake).registry_marker("WIN11-LAB-01") == value
    assert fake.env["DAREDEVIL_PROBE_TARGET"] == "WIN11-LAB-01"
    assert fake.env["DAREDEVIL_PROBE_SSL"] == "1"
    assert "WIN11-LAB-01" not in " ".join(fake.argv)  # target never on the command line


def test_remoting_probe_through_an_address_checks_the_computer_name() -> None:
    fake = FakePowerShell("host=SRV22-LAB-01\n1\n")
    probe = RemotingMarkerProbe(
        runner=fake, addresses={"SRV22-LAB-01": "203.0.113.7"}, skip_cert_check=True
    )
    assert probe.registry_marker("SRV22-LAB-01") == 1
    assert fake.env["DAREDEVIL_PROBE_TARGET"] == "203.0.113.7"
    assert fake.env["DAREDEVIL_SKIP_CERT_CHECK"] == "1"
    # A reassigned IP that now belongs to another machine can't lend it its marker.
    other = RemotingMarkerProbe(
        runner=FakePowerShell("host=SOMEONE-ELSE\n1\n"),
        addresses={"SRV22-LAB-01": "203.0.113.7"},
    )
    with pytest.raises(ConnectionError, match="answered as SOMEONE-ELSE"):
        other.registry_marker("SRV22-LAB-01")
    silent = RemotingMarkerProbe(
        runner=FakePowerShell("1\n"), addresses={"SRV22-LAB-01": "203.0.113.7"}
    )
    with pytest.raises(ConnectionError, match="no computer name"):
        silent.registry_marker("SRV22-LAB-01")
    # By name, the host= line is read and ignored.
    assert (
        RemotingMarkerProbe(runner=FakePowerShell("host=WIN11-LAB-01\nabsent\n")).registry_marker(
            "WIN11-LAB-01"
        )
        is None
    )
    with pytest.raises(ValueError, match="unsafe address"):
        RemotingMarkerProbe(addresses={"SRV22-LAB-01": "$(evil)"})


def test_remoting_probe_failure_raises() -> None:
    probe = RemotingMarkerProbe(runner=FakePowerShell("", code=1), use_ssl=False)
    with pytest.raises(ConnectionError, match="denied"):
        probe.registry_marker("WIN11-LAB-01")


class LiveLike:
    name = "loganalytics"
    simulated = False

    def hosts(self) -> list[Host]:
        return [Host(host_id="WIN11-LAB-01", tags=("daredevil-lab",))]


def test_device_tags_only_from_live_sources() -> None:
    fixture = FixtureSource(project_root() / "tests" / "fixtures" / "baseline")
    with pytest.raises(ValueError, match="live source"):
        RemotingMarkerProbe(fixture)
    probe = RemotingMarkerProbe(LiveLike())  # type: ignore[arg-type]
    assert probe.device_tags("WIN11-LAB-01") == {"daredevil-lab"}
    assert probe.device_tags("WIN11-LAB-02") == frozenset()
    assert RemotingMarkerProbe().device_tags("WIN11-LAB-01") == frozenset()


def test_cli_kingpin_list() -> None:
    result = CliRunner().invoke(app, ["kingpin", "list"])
    assert result.exit_code == 0, result.output
    assert "KP-DECEIVE-RTP" in result.output
    assert "KP-ERASE-LOG" in result.output
    assert "DD-005" in result.output


def test_cli_kingpin_check_refuses_and_has_no_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DAREDEVIL_KINGPIN__AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    runner = CliRunner()
    refused = runner.invoke(
        app, ["kingpin", "check", "--host", "WIN11-LAB-02", "--technique", "KP-ERASE-LOG"]
    )
    assert refused.exit_code == 3
    assert "unknown-host" in refused.output
    forced = runner.invoke(
        app,
        ["kingpin", "check", "--host", "WIN11-LAB-02", "--technique", "KP-ERASE-LOG", "--force"],
    )
    assert forced.exit_code == 2  # usage error: the flag does not exist
    assert (tmp_path / "audit.jsonl").is_file()


def test_cli_kingpin_check_authorizes_with_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DAREDEVIL_KINGPIN__AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("DAREDEVIL_KINGPIN__ALLOWED_HOSTS", '["WIN11-LAB-02"]')

    class Marked:
        def registry_marker(self, host: str) -> int | None:
            return 1

        def device_tags(self, host: str) -> frozenset[str]:
            return frozenset()

    monkeypatch.setattr("daredevil.cli._marker_probe", lambda settings: Marked())
    monkeypatch.setattr("daredevil.kingpin.guard.local_names", lambda: frozenset({"DEV"}))
    result = CliRunner().invoke(
        app, ["kingpin", "check", "--host", "WIN11-LAB-02", "--technique", "KP-ERASE-LOG"]
    )
    assert result.exit_code == 0, result.output
    assert "authorized" in result.output


def test_test_driver_folder_holds_source_only() -> None:
    """KP-KILL-DRIVER ships source and scripts, never a built, signed or third-party driver."""
    folder = EMULATIONS / "KP-KILL-DRIVER"
    binaries = {".sys", ".cat", ".inf", ".pfx", ".cer", ".pvk", ".dll", ".exe", ".zip"}
    tracked = [p for p in folder.rglob("*") if p.is_file()]
    assert not [p for p in tracked if p.suffix.lower() in binaries]
    assert (folder / "src" / "ddtest.c").is_file()
    source = (folder / "src" / "ddtest.c").read_text(encoding="utf-8")
    # Benign by construction: no device object, no IOCTL dispatch.
    assert "WdfDeviceCreate" not in source
    assert "IRP_MJ_DEVICE_CONTROL" not in source
    assert "EvtIoDeviceControl" not in source
