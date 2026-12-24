"""Kingpin run loop (BUILD_PLAN §7.2): guard → checkpoint → emulate → poll → revert → restore.

The loop is plain Python over two small interfaces so every step can be tested with fakes:

* ``LabExecutor`` takes and restores Hyper-V checkpoints and runs a technique's ``emulate.ps1``
  / ``revert.ps1`` on the lab VM (live implementation: ``kingpin.lab.RemotingLabExecutor``).
* ``AlertPoller`` looks for the expected Sentinel alert (live: ``kingpin.lab.SentinelAlertPoller``).

Order is fixed and not configurable: the guard (allow-list + lab marker + revert script) runs
first and nothing touches the host if it refuses. Once a checkpoint exists, ``revert.ps1`` and
the checkpoint restore always run, even if the emulation or the polling failed. Every step is
written to ``kingpin/audit.jsonl``; each expected detection becomes one ``EvidenceRecord``,
also saved as JSON under ``kingpin.evidence_dir``, which the scorecard reads.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

import structlog

from daredevil.config import Settings, detections_dir, resolve_path
from daredevil.detections.registry import Detection, load_detections
from daredevil.kingpin import audit, catalog
from daredevil.kingpin.guard import MarkerProbe, audit_log, authorize
from daredevil.models import EvidenceRecord

log = structlog.get_logger(__name__)

Clock = Callable[[], datetime]
Sleeper = Callable[[float], None]


class KingpinError(RuntimeError):
    """A run could not complete (the host has still been reverted and restored)."""


@dataclass(frozen=True)
class Alert:
    ref: str
    time: datetime


class LabExecutor(Protocol):
    def checkpoint(self, host: str, run_id: str) -> None: ...

    def restore(self, host: str, run_id: str) -> None: ...

    def run_script(
        self, host: str, technique_id: str, script: Literal["emulate", "revert"]
    ) -> str: ...


class AlertPoller(Protocol):
    def find_alert(self, alert_name: str, host: str, since: datetime) -> Alert | None: ...


@dataclass(frozen=True)
class Proof:
    """One detection a technique is expected to trigger (from its ``kingpin.yaml``)."""

    detection_id: str
    host: str
    alert_name: str
    timeout_s: int
    offline_scenario: str | None
    entity: str | None = None

    @property
    def finding_host(self) -> str:
        """The host a finding should name: the alert entity when it isn't an endpoint."""
        return self.entity or self.host


def proofs_by_technique(
    settings: Settings, detections: Sequence[Detection] | None = None
) -> dict[str, list[Proof]]:
    """Map each technique to the detections whose ``kingpin.yaml`` points at it."""
    found = detections if detections is not None else load_detections(detections_dir(settings))
    proofs: dict[str, list[Proof]] = {}
    for det in found:
        if not det.kingpin:
            continue
        test = catalog.load_kingpin_test(det.path(det.kingpin))
        proofs.setdefault(test.technique, []).append(
            Proof(
                detection_id=det.id,
                host=test.host,
                alert_name=test.expect.alert_name,
                timeout_s=test.expect.timeout_s,
                offline_scenario=test.offline.scenario if test.offline else None,
                entity=test.expect.entity,
            )
        )
    return {k: sorted(v, key=lambda p: p.detection_id) for k, v in sorted(proofs.items())}


def new_run_id(now: datetime) -> str:
    """``kp-<UTC timestamp>-<random>``: safe as a Hyper-V checkpoint name."""
    return f"kp-{now.astimezone(UTC):%Y%m%dt%H%M%Sz}-{secrets.token_hex(3)}"


def evidence_dir(settings: Settings) -> Path:
    return resolve_path(settings.kingpin.evidence_dir, "docs/evidence")


def save_evidence(settings: Settings, record: EvidenceRecord) -> Path:
    folder = evidence_dir(settings)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{record.run_id}-{record.detection_id}.json"
    path.write_text(record.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")
    return path


def load_evidence(settings: Settings) -> list[EvidenceRecord]:
    folder = evidence_dir(settings)
    if not folder.is_dir():
        return []
    return [
        EvidenceRecord.model_validate_json(p.read_text(encoding="utf-8"))
        for p in sorted(folder.glob("*.json"))
    ]


class Runner:
    """Runs techniques against one lab host. Construct one per CLI invocation."""

    def __init__(
        self,
        settings: Settings,
        *,
        probe: MarkerProbe,
        executor: LabExecutor,
        poller: AlertPoller,
        clock: Clock | None = None,
        sleep: Sleeper | None = None,
        save: bool = True,
    ) -> None:
        self.settings = settings
        self.probe = probe
        self.executor = executor
        self.poller = poller
        self.clock = clock or (lambda: datetime.now(UTC))
        self.sleep = sleep or time.sleep
        self.save = save
        self.proofs = proofs_by_technique(settings)

    def _audit(
        self,
        event: audit.AuditEvent,
        host: str,
        technique_id: str,
        run_id: str,
        detail: str = "",
        evidence: EvidenceRecord | None = None,
    ) -> None:
        audit.append(
            audit_log(self.settings),
            audit.AuditEntry(
                event=event,
                operator=audit.current_operator(),
                host=host,
                technique_id=technique_id,
                run_id=run_id,
                detail=detail,
                evidence=evidence,
            ),
        )

    def run(self, technique_id: str, host: str) -> list[EvidenceRecord]:
        """Run one technique end to end and return one record per expected detection."""
        proofs = self.proofs.get(technique_id)
        if not proofs:
            raise KingpinError(f"no detection's kingpin.yaml expects {technique_id}")
        started = self.clock()
        run_id = new_run_id(started)
        clearance = authorize(host, technique_id, self.settings, self.probe, run_id=run_id)
        target = clearance.host.host
        if clearance.technique.kind == "replay":
            raise KingpinError(
                f"{technique_id} is a telemetry replay, not a script: ingest its replay.jsonl "
                "into the lab workspace instead (see its README)"
            )
        self._audit("started", target, technique_id, run_id, "checkpoint, then emulate.ps1")
        self.executor.checkpoint(target, run_id)
        alerts: dict[str, Alert] = {}
        failure: str | None = None
        reverted = False
        try:
            self.executor.run_script(target, technique_id, "emulate")
            alerts = self._poll(proofs, target, started)
        except Exception as exc:  # the host must still be reverted and restored
            failure = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                self.executor.run_script(target, technique_id, "revert")
                reverted = True
            except Exception as exc:
                failure = failure or f"revert failed: {type(exc).__name__}: {exc}"
            try:
                self.executor.restore(target, run_id)
            except Exception as exc:
                # Never hide a failed restore behind an earlier error: the host state is unknown.
                restore_error = f"checkpoint restore failed: {type(exc).__name__}: {exc}"
                failure = f"{failure}; {restore_error}" if failure else restore_error

        records = [
            EvidenceRecord(
                run_id=run_id,
                technique_id=technique_id,
                detection_id=p.detection_id,
                host=target,
                started_at=started,
                detected=p.detection_id in alerts,
                time_to_detect_s=(
                    (alerts[p.detection_id].time - started).total_seconds()
                    if p.detection_id in alerts
                    else None
                ),
                alert_ref=alerts[p.detection_id].ref if p.detection_id in alerts else None,
                reverted=reverted,
                operator=audit.current_operator(),
                mode="lab",
                notes=failure or "",
            )
            for p in proofs
        ]
        for record in records:
            if self.save and failure is None:
                save_evidence(self.settings, record)
            self._audit(
                "failed" if failure else "completed",
                target,
                technique_id,
                run_id,
                failure or ("detected" if record.detected else "not detected"),
                record,
            )
        if failure:
            raise KingpinError(f"{technique_id} on {target}: {failure}")
        return records

    def _poll(self, proofs: list[Proof], host: str, since: datetime) -> dict[str, Alert]:
        found: dict[str, Alert] = {}
        deadline = {p.detection_id: since.timestamp() + p.timeout_s for p in proofs}
        interval = self.settings.kingpin.poll_interval_s
        while True:
            now = self.clock()
            for p in proofs:
                if p.detection_id in found or now.timestamp() > deadline[p.detection_id]:
                    continue
                alert = self.poller.find_alert(p.alert_name, host, since)
                if alert is not None:
                    found[p.detection_id] = alert
                    log.info("kingpin_detected", detection=p.detection_id, ref=alert.ref)
            waiting = [
                p
                for p in proofs
                if p.detection_id not in found and now.timestamp() <= deadline[p.detection_id]
            ]
            if not waiting:
                return found
            self.sleep(interval)

    def run_all(self, host: str) -> tuple[list[EvidenceRecord], dict[str, str]]:
        """Every script technique in turn; returns the records and the techniques not run."""
        folders = catalog.technique_folders(
            resolve_path(self.settings.kingpin.emulations_dir, "lab/emulations")
        )
        records: list[EvidenceRecord] = []
        skipped: dict[str, str] = {}
        for technique_id in self.proofs:
            folder = folders.get(technique_id)
            if folder is None:
                skipped[technique_id] = "no emulation folder"
                continue
            if catalog.load_technique(folder).kind == "replay":
                skipped[technique_id] = "replay technique: ingest replay.jsonl (see its README)"
                continue
            try:
                records.extend(self.run(technique_id, host))
            except KingpinError as exc:
                skipped[technique_id] = str(exc)
        return records, skipped


def simulate(
    settings: Settings, detections: Sequence[Detection] | None = None
) -> list[EvidenceRecord]:
    """Replay each detection's offline proof scenario. **Not lab evidence**: mode ``simulated``.

    For every ``kingpin.yaml`` with an ``offline.scenario``, hunt that fixture and record
    whether the detection fired on the expected host. There is no real clock behind a fixture,
    so ``time_to_detect_s`` stays empty.
    """
    from datetime import timedelta

    from daredevil.config import fixtures_dir
    from daredevil.detections.runner import hunt_window, run_detections
    from daredevil.sources import FixtureSource

    found = (
        list(detections) if detections is not None else load_detections(detections_dir(settings))
    )
    records: list[EvidenceRecord] = []
    hunts: dict[str, tuple[datetime, set[tuple[str, str]]]] = {}
    for technique_id, proofs in proofs_by_technique(settings, found).items():
        for proof in proofs:
            if proof.offline_scenario is None:
                continue
            if proof.offline_scenario not in hunts:
                source = FixtureSource(fixtures_dir(settings) / proof.offline_scenario)
                start, end = hunt_window(source, timedelta(hours=source.manifest.hunt_hours))
                result = run_detections(source, settings, found, start, end)
                hits = {(f.detection_id, f.host_id) for f in result.findings}
                hunts[proof.offline_scenario] = (end, hits)
            end, hits = hunts[proof.offline_scenario]
            hit = (proof.detection_id, proof.finding_host) in hits
            records.append(
                EvidenceRecord(
                    run_id=f"sim-{proof.offline_scenario}",
                    technique_id=technique_id,
                    detection_id=proof.detection_id,
                    host=proof.host,
                    started_at=end,
                    detected=hit,
                    time_to_detect_s=None,
                    alert_ref=None,
                    reverted=True,
                    operator="simulation",
                    mode="simulated",
                    notes=f"fixture replay of {proof.offline_scenario}; not lab evidence",
                )
            )
    return records
