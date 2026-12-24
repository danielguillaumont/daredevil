"""Kingpin run loop, live plumbing and scorecard. Every executor, poller, process and query
runner here is a fake: nothing reaches WinRM, Hyper-V, a lab script or Sentinel."""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest

from daredevil.config import Settings, detections_dir, project_root
from daredevil.detections.registry import load_detections
from daredevil.kingpin import audit, lab, runner
from daredevil.kingpin import scorecard as sc
from daredevil.kingpin.catalog import load_technique, technique_folders
from daredevil.kingpin.guard import GuardRefusal
from daredevil.kingpin.runner import Alert, KingpinError, Runner, proofs_by_technique
from daredevil.models import EvidenceRecord

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
HOST = "WIN11-LAB-02"


class Probe:
    def __init__(self, marker: int | None = 1) -> None:
        self.marker = marker

    def registry_marker(self, host: str) -> int | None:
        return self.marker

    def device_tags(self, host: str) -> frozenset[str]:
        return frozenset()


class Executor:
    def __init__(self, fail: str | tuple[str, ...] | None = None) -> None:
        self.calls: list[str] = []
        self.fail = (fail,) if isinstance(fail, str) else (fail or ())

    def _step(self, step: str) -> None:
        self.calls.append(step)
        if step in self.fail:
            raise RuntimeError(f"{step} broke")

    def checkpoint(self, host: str, run_id: str) -> None:
        self._step("checkpoint")

    def restore(self, host: str, run_id: str) -> None:
        self._step("restore")

    def run_script(self, host: str, technique_id: str, script: Literal["emulate", "revert"]) -> str:
        self._step(f"{script}:{technique_id}")
        return ""


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Poller:
    """Alerts appear ``after`` seconds into the run (None: never)."""

    def __init__(self, clock: Clock, after: dict[str, float | None]) -> None:
        self.clock, self.after = clock, after
        self.queries = 0

    def find_alert(self, alert_name: str, host: str, since: datetime) -> Alert | None:
        self.queries += 1
        det = alert_name.split()[1]
        delay = self.after.get(det)
        if delay is None or self.clock() < since + timedelta(seconds=delay):
            return None
        return Alert(ref=f"alert-{det}", time=since + timedelta(seconds=delay))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        kingpin={
            "allowed_hosts": ["WIN11-LAB-01", HOST],
            "audit_log": tmp_path / "audit.jsonl",
            "evidence_dir": tmp_path / "evidence",
            "poll_interval_s": 60,
        }
    )


def make(settings: Settings, executor: Executor, after: dict[str, float | None],
         marker: int | None = 1) -> tuple[Runner, Clock, Poller]:  # fmt: skip
    clock = Clock()
    poller = Poller(clock, after)
    run = Runner(
        settings,
        probe=Probe(marker),
        executor=executor,
        poller=poller,
        clock=clock,
        sleep=clock.sleep,
    )
    return run, clock, poller


def test_full_loop_order_evidence_and_audit(settings: Settings) -> None:
    executor = Executor()
    run, _, _ = make(settings, executor, {"DD-008": 120, "DD-002": 1500})
    records = run.run("KP-KILL-SVC", HOST)

    assert executor.calls == [
        "checkpoint",
        "emulate:KP-KILL-SVC",
        "revert:KP-KILL-SVC",
        "restore",
    ]
    by_det = {r.detection_id: r for r in records}
    assert set(by_det) == {"DD-002", "DD-008"}  # DD-011 is proved by KP-ERASE-SYSMON
    assert all(r.detected and r.reverted and r.mode == "lab" for r in records)
    assert by_det["DD-008"].time_to_detect_s == 120
    assert by_det["DD-002"].time_to_detect_s == 1500
    assert by_det["DD-008"].alert_ref == "alert-DD-008"

    saved = runner.load_evidence(settings)
    assert {r.detection_id for r in saved} == set(by_det)
    events = [e.event for e in audit.read(settings.kingpin.audit_log)]
    assert events == ["authorized", "started", "completed", "completed"]


def test_guard_refusal_touches_nothing(settings: Settings) -> None:
    executor = Executor()
    run, _, poller = make(settings, executor, {}, marker=None)
    with pytest.raises(GuardRefusal):
        run.run("KP-ERASE-ETW", HOST)
    with pytest.raises(GuardRefusal):
        make(settings, executor, {})[0].run("KP-ERASE-ETW", "SOME-OTHER-HOST")
    assert executor.calls == []
    assert poller.queries == 0
    assert runner.load_evidence(settings) == []


def test_emulation_failure_still_reverts_and_restores(settings: Settings) -> None:
    executor = Executor(fail="emulate:KP-ERASE-ETW")
    run, _, poller = make(settings, executor, {"DD-012": 60})
    with pytest.raises(KingpinError, match="emulate"):
        run.run("KP-ERASE-ETW", HOST)
    assert executor.calls[-2:] == ["revert:KP-ERASE-ETW", "restore"]
    assert poller.queries == 0
    assert runner.load_evidence(settings) == []  # a failed run is never published as evidence
    assert audit.read(settings.kingpin.audit_log)[-1].event == "failed"


def test_restore_failure_is_reported_even_after_a_revert_failure(settings: Settings) -> None:
    executor = Executor(fail=("revert:KP-ERASE-ETW", "restore"))
    run, _, _ = make(settings, executor, {"DD-012": 60})
    with pytest.raises(KingpinError, match=r"revert failed.*checkpoint restore failed"):
        run.run("KP-ERASE-ETW", HOST)


def test_revert_failure_is_reported_and_checkpoint_restored(settings: Settings) -> None:
    executor = Executor(fail="revert:KP-ERASE-ETW")
    run, _, _ = make(settings, executor, {"DD-012": 60})
    with pytest.raises(KingpinError, match="revert failed"):
        run.run("KP-ERASE-ETW", HOST)
    assert executor.calls[-1] == "restore"
    last = audit.read(settings.kingpin.audit_log)[-1]
    assert last.evidence is not None
    assert last.evidence.reverted is False


def test_missed_detection_times_out(settings: Settings) -> None:
    run, clock, poller = make(settings, Executor(), {"DD-012": None})
    (record,) = run.run("KP-ERASE-ETW", HOST)
    assert not record.detected
    assert record.time_to_detect_s is None
    assert clock.now - T0 >= timedelta(seconds=3600)  # DD-012's kingpin.yaml timeout
    assert clock.now - T0 < timedelta(seconds=3600 + 120)
    assert poller.queries > 1
    assert runner.load_evidence(settings)[0].detected is False


def test_replay_technique_is_not_run_live(settings: Settings) -> None:
    executor = Executor()
    run, _, _ = make(settings, executor, {})
    with pytest.raises(KingpinError, match="replay"):
        run.run("KP-DECEIVE-WSC", HOST)
    with pytest.raises(KingpinError, match="no detection"):
        run.run("KP-NOT-REAL", HOST)
    assert executor.calls == []


def test_run_all_covers_every_script_technique(settings: Settings) -> None:
    executor = Executor()
    every = {d.id: 30.0 for d in DETECTIONS}
    run, _, _ = make(settings, executor, every)
    records, skipped = run.run_all(HOST)
    proofs = proofs_by_technique(settings)
    folders = technique_folders(project_root() / "lab" / "emulations")
    kinds = {t: load_technique(folders[t]).kind for t in proofs}
    replays = {t for t, kind in kinds.items() if kind == "replay"}
    # Every replay technique ships the replay.jsonl that gen.py writes, and only those skip.
    shipped = {t for t, folder in folders.items() if (folder / "replay.jsonl").exists()}
    assert set(skipped) == replays == shipped
    assert {"KP-DECEIVE-WSC", "KP-KILL-FREEZE", "KP-KILL-BTR"} <= replays
    by_replay = {p.detection_id for t in replays for p in proofs[t]}
    detected = {r.detection_id for r in records if r.detected}
    assert detected == {d.id for d in DETECTIONS} - by_replay
    scripts = len(proofs) - len(replays)
    emulated = [c for c in executor.calls if c.startswith("emulate:")]
    assert len(emulated) == scripts
    assert executor.calls.count("checkpoint") == executor.calls.count("restore") == scripts


# --- live plumbing with fake process / query runners ----------------------------------------


class Proc:
    def __init__(self, returncode: int = 0, stdout: str = "ok") -> None:
        self.returncode, self.stdout = returncode, stdout
        self.seen: list[tuple[list[str], dict[str, str]]] = []

    def __call__(
        self, args: Sequence[str], env: Mapping[str, str]
    ) -> subprocess.CompletedProcess[str]:
        self.seen.append((list(args), dict(env)))
        return subprocess.CompletedProcess(list(args), self.returncode, self.stdout, "boom")


def test_remoting_executor_commands_and_validation() -> None:
    proc = Proc()
    ex = lab.RemotingLabExecutor(hyperv_host="HV-LAB", runner=proc)
    ex.checkpoint(HOST, "kp-20261201t090000z-abc123")
    ex.run_script(HOST, "KP-ERASE-ETW", "emulate")
    ex.restore(HOST, "kp-20261201t090000z-abc123")

    (_, cp_env), (_, em_env), (_, rs_env) = proc.seen
    assert cp_env["DAREDEVIL_TARGET"] == "HV-LAB"
    assert "Save-LabCheckpoint -VmName 'WIN11-LAB-02'" in cp_env["DAREDEVIL_COMMAND"]
    assert em_env["DAREDEVIL_TARGET"] == HOST
    assert (
        em_env["DAREDEVIL_COMMAND"] == "& .\\emulations\\KP-ERASE-ETW\\emulate.ps1 -Confirm:$false"
    )
    assert em_env["DAREDEVIL_COPY"] == '["tools", "emulations/KP-ERASE-ETW"]'
    assert "Restore-LabCheckpoint" in rs_env["DAREDEVIL_COMMAND"]
    # Host and command only ever travel in the environment, never on the command line.
    assert all(HOST not in " ".join(args) for args, _ in proc.seen)
    assert em_env["DAREDEVIL_REMOTING_SSL"] == "1"

    for bad in ("WIN11-LAB-02; Stop-Computer", "x'y", "", "-WIN11"):
        with pytest.raises(ValueError, match="unsafe"):
            ex.run_script(bad, "KP-ERASE-ETW", "emulate")
    with pytest.raises(ValueError, match="unsafe"):
        ex.run_script(HOST, "KP-ERASE-ETW\\..\\x", "emulate")
    with pytest.raises(ValueError, match="unsafe"):
        ex.checkpoint(HOST, "run id with spaces")
    with pytest.raises(RuntimeError, match="boom"):
        lab.RemotingLabExecutor(runner=Proc(returncode=1)).run_script(
            HOST, "KP-ERASE-ETW", "revert"
        )


def test_remoting_executor_azure_lab() -> None:
    """Azure lab: checkpoints are local az snapshots, the VM is reached by its mapped address."""
    proc = Proc()
    ex = lab.RemotingLabExecutor(
        runner=proc,
        platform="azure",
        azure_resource_group="rg-daredevil-lab",
        addresses={"srv22-lab-01": "203.0.113.7"},
        skip_cert_check=True,
    )
    ex.checkpoint("SRV22-LAB-01", "kp-1")
    ex.run_script("SRV22-LAB-01", "KP-ERASE-ETW", "emulate")
    ex.restore("SRV22-LAB-01", "kp-1")
    (_, cp_env), (_, em_env), (_, rs_env) = proc.seen
    assert cp_env["DAREDEVIL_TARGET"] == ""  # snapshots run on this machine
    assert cp_env["DAREDEVIL_COMMAND"] == (
        ". .\\azure\\AzureCheckpoint.ps1; Save-LabCheckpoint -VmName 'SRV22-LAB-01' "
        "-RunId 'kp-1' -ResourceGroup 'rg-daredevil-lab' -Confirm:$false"
    )
    assert "Restore-LabCheckpoint" in rs_env["DAREDEVIL_COMMAND"]
    assert em_env["DAREDEVIL_TARGET"] == "203.0.113.7"
    assert em_env["DAREDEVIL_SKIP_CERT_CHECK"] == "1"
    # Unmapped hosts are reached by name.
    ex.run_script("SRV22-LAB-02", "KP-ERASE-ETW", "revert")
    assert proc.seen[-1][1]["DAREDEVIL_TARGET"] == "SRV22-LAB-02"

    with pytest.raises(ValueError, match="azure_resource_group"):
        lab.RemotingLabExecutor(platform="azure")
    with pytest.raises(ValueError, match="unsafe resource group"):
        lab.RemotingLabExecutor(platform="azure", azure_resource_group="rg'; rm")
    with pytest.raises(ValueError, match="unsafe address"):
        lab.RemotingLabExecutor(addresses={"SRV22-LAB-01": "1.2.3.4; Stop-Computer"})


class Query:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.queries: list[str] = []

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        self.queries.append(query)
        return self.rows


def test_alert_query_and_poller() -> None:
    kql = lab.alert_query('Daredevil DD-012 "quiet" \\ test', "win11-lab-02.lab.local", T0)
    assert 'AlertName == "Daredevil DD-012 \\"quiet\\" \\\\ test"' in kql
    assert '"WIN11-LAB-02"' in kql
    assert "datetime(2026-12-01T09:00:00Z)" in kql
    assert not any(w in kql.lower() for w in ("| delete", ".set", ".drop", "ingest"))

    hit = Query([{"SystemAlertId": "a-1", "TimeGenerated": T0 + timedelta(minutes=20)}])
    alert = lab.SentinelAlertPoller(hit).find_alert("Daredevil DD-012 x", HOST, T0)
    assert alert == Alert(ref="a-1", time=T0 + timedelta(minutes=20))
    assert lab.SentinelAlertPoller(Query([])).find_alert("x", HOST, T0) is None


# --- scorecard ------------------------------------------------------------------------------

DETECTIONS = load_detections(detections_dir(Settings()))


def _record(det: str, detected: bool, mode: Literal["lab", "simulated"] = "lab",
            ttd: float | None = 600.0, at: datetime = T0) -> EvidenceRecord:  # fmt: skip
    return EvidenceRecord(
        run_id=f"kp-{det}-{at:%H%M}",
        technique_id="KP-X-Y",
        detection_id=det,
        host=HOST,
        started_at=at,
        detected=detected,
        time_to_detect_s=ttd if detected else None,
        alert_ref=None,
        reverted=True,
        operator="tester",
        mode=mode,
    )


def test_empty_lab_scorecard_is_honest() -> None:
    card = sc.build(DETECTIONS, [], {}, "lab")
    n = len(DETECTIONS)
    assert (card.total, card.run, card.detected) == (n, 0, 0)
    assert card.headline == f"0 of {n} detected · 0 of {n} run in lab"
    assert all(r.status == "not run" for r in card.rows)
    assert f"0/{n} run" in sc.badge(card)


def test_lab_scorecard_ignores_simulated_records_and_keeps_latest() -> None:
    records = [
        _record("DD-012", False, at=T0),
        _record("DD-012", True, ttd=900, at=T0 + timedelta(days=1)),
        _record("DD-009", True, ttd=300),
        _record("DD-001", True, mode="simulated"),
    ]
    card = sc.build(DETECTIONS, records, {}, "lab")
    status = {r.detection_id: r.status for r in card.rows}
    assert status["DD-012"] == "detected"
    assert status["DD-009"] == "detected"
    assert status["DD-001"] == "not run"
    assert card.median_time_to_detect_s == 600
    assert card.last_run == T0 + timedelta(days=1)
    assert f"2/{len(DETECTIONS)} detected" in sc.badge(card)


def test_simulated_scorecard_is_labelled_everywhere() -> None:
    card = sc.build(DETECTIONS, [_record("DD-001", True, mode="simulated")], {}, "simulated")
    rendered = sc.render(card)
    assert sc.SIMULATED_LABEL in rendered["md"]
    assert sc.SIMULATED_LABEL in rendered["json"]
    assert "simulated" in rendered["svg"]
    assert sc.outputs(Path("docs"), "simulated")["md"].name == "scorecard-simulated.md"


def test_committed_lab_scorecard_is_current() -> None:
    settings = Settings()
    techniques = {
        p.detection_id: t
        for t, proofs in runner.proofs_by_technique(settings, DETECTIONS).items()
        for p in proofs
    }
    card = sc.build(DETECTIONS, runner.load_evidence(settings), techniques, "lab")
    assert sc.stale(card, project_root() / "docs") == [], "run `daredevil kingpin scorecard`"


def test_evidence_folder_holds_no_fabricated_records() -> None:
    """Until the lab runs, docs/evidence has only its README (KICKOFF: never fabricate)."""
    folder = project_root() / "docs" / "evidence"
    for record in runner.load_evidence(Settings()):
        assert record.mode == "lab"
        assert record.operator != "simulation"
    assert (folder / "README.md").is_file()


def test_lab_steps_get_the_configured_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """An Azure restore takes minutes; the 120 s probe timeout killed it mid-way."""
    seen: list[float] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    ex = lab.RemotingLabExecutor(
        platform="azure", azure_resource_group="rg-daredevil-lab", timeout_s=1500
    )
    ex.restore("SRV22-LAB-01", "kp-1")
    assert seen == [1500.0]
