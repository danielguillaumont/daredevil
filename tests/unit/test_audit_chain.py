"""The hash-chained audit logs (``daredevil.audit``) and ``daredevil audit verify``."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from daredevil import audit
from daredevil.cli import app
from daredevil.kingpin import audit as kingpin_audit

T0 = datetime(2026, 11, 2, tzinfo=UTC)


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_chain_links_every_line_and_verifies(tmp_path: Path) -> None:
    log = tmp_path / "a.jsonl"
    for i in range(3):
        audit.append(log, {"n": i})
    lines = _lines(log)
    assert lines[0]["prev"] == audit.GENESIS
    assert lines[1]["prev"] == lines[0]["hash"]
    report = audit.verify(log)
    assert report.ok
    assert report.chained == 3
    assert report.head == lines[-1]["hash"]


def test_verify_finds_edits_removals_and_garbage(tmp_path: Path) -> None:
    log = tmp_path / "a.jsonl"
    for i in range(3):
        audit.append(log, {"n": i})
    original = log.read_text(encoding="utf-8").splitlines()

    log.write_text("\n".join([original[0], original[2]]) + "\n", encoding="utf-8")
    assert "line 2: prev does not match" in audit.verify(log).problems[0]

    edited = json.loads(original[1]) | {"n": 99}
    log.write_text("\n".join([original[0], json.dumps(edited), original[2]]), encoding="utf-8")
    assert "line 2: content does not match its hash" in audit.verify(log).problems[0]

    log.write_text(original[0] + "\n{not json\n", encoding="utf-8")
    assert "line 2: not JSON" in audit.verify(log).problems[0]

    log.write_text(original[0] + "\n[1]\n", encoding="utf-8")
    assert "not a JSON object" in audit.verify(log).problems[0]

    log.write_text(original[0] + '\n{"legacy": true}\n', encoding="utf-8")
    assert "unchained line after the chain started" in audit.verify(log).problems[0]


def test_legacy_lines_at_the_start_are_accepted(tmp_path: Path) -> None:
    log = tmp_path / "a.jsonl"
    log.write_text('{"old": 1}\n\n', encoding="utf-8")
    assert audit.last_hash(log) == audit.GENESIS
    audit.append(log, {"new": 1})
    report = audit.verify(log)
    assert report.ok
    assert report.legacy == 1
    assert report.chained == 1
    assert audit.verify(tmp_path / "missing.jsonl").lines == 0
    (tmp_path / "empty.jsonl").write_text("\n", encoding="utf-8")
    assert audit.last_hash(tmp_path / "empty.jsonl") == audit.GENESIS
    (tmp_path / "bad.jsonl").write_text("nope\n", encoding="utf-8")
    assert audit.last_hash(tmp_path / "bad.jsonl") == audit.GENESIS


def test_kingpin_audit_entries_are_chained(tmp_path: Path) -> None:
    log = tmp_path / "kingpin.jsonl"
    for event in ("authorized", "started"):
        kingpin_audit.append(
            log,
            kingpin_audit.AuditEntry(event=event, operator="o", host="H", technique_id="KP-A-B"),
        )
    assert audit.verify(log).chained == 2
    assert [e.event for e in kingpin_audit.read(log)] == ["authorized", "started"]


class Inner:
    def __init__(self) -> None:
        self.calls = 0

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        self.calls += 1
        return [{"q": query}]


def test_audited_runner_logs_before_it_queries(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("DAREDEVIL_OPERATOR", "analyst")
    log = tmp_path / "queries.jsonl"
    inner = Inner()
    runner = audit.AuditedRunner(inner, log, purpose="verdict")
    assert runner.run("SecurityEvent | take 1", T0, T0) == [{"q": "SecurityEvent | take 1"}]
    entry = _lines(log)[0]
    assert entry["operator"] == "analyst"
    assert entry["purpose"] == "verdict"
    assert entry["query"] == "SecurityEvent | take 1"
    assert len(entry["query_sha256"]) == 64
    assert inner.calls == 1


def test_cli_audit_verify(tmp_path: Path) -> None:
    log = tmp_path / "a.jsonl"
    audit.append(log, {"n": 1})
    cli = CliRunner()
    ok = cli.invoke(app, ["audit", "verify", str(log)])
    assert ok.exit_code == 0, ok.output
    assert "chain intact" in ok.output
    log.write_text(log.read_text(encoding="utf-8").replace('"n":1', '"n":2'), encoding="utf-8")
    bad = cli.invoke(app, ["audit", "verify", str(log)])
    assert bad.exit_code == 1
    assert "edited" in bad.output
