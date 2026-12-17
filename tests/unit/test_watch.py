"""`daredevil watch`: incidents, state, outputs, the loop, host groups, and the Phase 8 gate."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import (
    HostGroup,
    OutputsConfig,
    Settings,
    SyslogOutput,
    WebhookOutput,
    detections_dir,
    fixtures_dir,
    load_settings,
)
from daredevil.detections.groups import group_of, group_settings, run_grouped
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import run_detections
from daredevil.models import Finding, Host, Severity
from daredevil.sources.fixture import FixtureSource
from daredevil.watch import outputs as out
from daredevil.watch.incidents import Alert, Incident, raise_level, reconcile
from daredevil.watch.loop import EXIT_ERRORS, EXIT_OK, EXIT_OPEN, RunReport, replay, run_once
from daredevil.watch.state import StateStore

T0 = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)
runner = CliRunner()


def finding(
    detection: str = "DD-003",
    host: str = "WIN11-LAB-02",
    minutes: int = 0,
    severity: Severity = "high",
    length: int = 0,
) -> Finding:
    start = T0 + timedelta(minutes=minutes)
    return Finding(
        detection_id=detection,
        title=f"{detection} title",
        host_id=host,
        severity=severity,
        confidence=0.9,
        family="silence",
        module="tripwire",
        attack=("T1685",),
        first_seen=start,
        last_seen=start + timedelta(minutes=length),
        summary=f"{detection} on {host}",
    )


def fold(
    incidents: list[Incident], findings: list[Finding], now_minutes: int
) -> tuple[list[Incident], list[Alert]]:
    changed, alerts = reconcile(
        incidents,
        findings,
        T0 + timedelta(minutes=now_minutes),
        join_minutes=120,
        resolve_after_minutes=60,
        escalate_after_minutes=[60, 240],
    )
    by_id = {i.incident_id: i for i in incidents}
    by_id.update({i.incident_id: i for i in changed})
    incidents[:] = list(by_id.values())
    return changed, alerts


# --- incidents ----------------------------------------------------------------------------


def test_one_incident_per_host_episode_and_severity_escalation() -> None:
    incidents: list[Incident] = []
    _, alerts = fold(
        incidents, [finding("DD-003"), finding("DD-002", minutes=10, severity="medium")], 15
    )
    assert [a.kind for a in alerts] == ["opened"]
    assert incidents[0].detections == ["DD-002", "DD-003"]
    # A critical finding joins: escalated, not a second incident.
    _, alerts = fold(incidents, [finding("DD-001", minutes=20, severity="critical")], 30)
    assert [(a.kind, a.previous_severity, a.severity) for a in alerts] == [
        ("escalated", "high", "critical")
    ]
    assert len(incidents) == 1


def test_escalates_with_duration_then_resolves() -> None:
    incidents: list[Incident] = []
    gap = finding("DD-012", severity="medium", length=30)
    assert [a.kind for a in fold(incidents, [gap], 30)[1]] == ["opened"]
    # The same gap, still growing: escalation steps at 60 and 240 minutes.
    _, alerts = fold(incidents, [finding("DD-012", severity="medium", length=90)], 90)
    assert [(a.kind, a.severity) for a in alerts] == [("escalated", "high")]
    _, alerts = fold(incidents, [finding("DD-012", severity="medium", length=300)], 300)
    assert [(a.kind, a.severity) for a in alerts] == [("escalated", "critical")]
    # Seen again but no longer growing: not activity, so it resolves after 60 minutes.
    assert fold(incidents, [finding("DD-012", severity="medium", length=300)], 330)[1] == []
    _, alerts = fold(incidents, [finding("DD-012", severity="medium", length=300)], 360)
    assert [a.kind for a in alerts] == ["resolved"]
    assert incidents[0].status == "resolved"


def test_resolved_hit_seen_again_opens_nothing() -> None:
    incidents: list[Incident] = []
    fold(incidents, [finding()], 5)
    assert [a.kind for a in fold(incidents, [finding()], 65)[1]] == ["resolved"]
    assert fold(incidents, [finding()], 120)[1] == []
    assert len(incidents) == 1


def test_new_episode_after_join_window_replaces_open_incident() -> None:
    incidents: list[Incident] = []
    fold(incidents, [finding()], 5)
    late = finding("DD-009", minutes=200)
    _, alerts = fold(incidents, [finding(), late], 200)
    assert sorted(a.kind for a in alerts) == ["opened", "resolved"]
    assert sorted(i.status for i in incidents) == ["open", "resolved"]


def test_hosts_get_separate_incidents() -> None:
    incidents: list[Incident] = []
    _, alerts = fold(incidents, [finding(), finding(host="WIN11-LAB-01")], 5)
    assert sorted(a.host_id or "" for a in alerts) == ["WIN11-LAB-01", "WIN11-LAB-02"]


def test_raise_level_caps_at_critical() -> None:
    assert raise_level("medium", 1) == "high"
    assert raise_level("high", 5) == "critical"


# --- state --------------------------------------------------------------------------------


def alert(kind: str = "opened", severity: Severity = "high", **kw: Any) -> Alert:
    return Alert(
        kind=kind,  # type: ignore[arg-type]
        time=T0,
        incident_id="INC-WIN11-LAB-02-20261109T1200",
        host_id="WIN11-LAB-02",
        severity=severity,
        title="Daredevil incident opened: WIN11-LAB-02",
        summary="DD-003 WFP filter | a=b\nnext",
        detections=["DD-003"],
        attack=["T1685"],
        first_seen=T0,
        **kw,
    )


def test_state_round_trip_and_outbox(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s" / "watch.sqlite")
    incidents: list[Incident] = []
    fold(incidents, [finding()], 5)
    store.save_incidents(incidents)
    assert store.incidents("open") == incidents
    a = alert()
    store.enqueue(a, ["x", "y"])
    store.enqueue(a, ["x"])  # idempotent
    assert store.outbox_size() == 2
    assert not store.failed(a, "x", "down", max_attempts=2)
    assert store.pending("x") == [(a, 1)]
    assert store.failed(a, "x", "down", max_attempts=2)  # dropped
    store.delivered(a, "y")
    assert store.outbox_size() == 0
    store.record_run(T0, {"findings": 1})
    assert store.runs() == [{"findings": 1}]
    store.close()


def test_state_refuses_newer_schema(tmp_path: Path) -> None:
    path = tmp_path / "watch.sqlite"
    store = StateStore(path)
    store.set_meta("schema_version", "99")
    store.close()
    with pytest.raises(RuntimeError, match="newer"):
        StateStore(path)


# --- outputs ------------------------------------------------------------------------------


def test_cef_escapes_header_and_extension() -> None:
    line = out.cef(alert())
    header, _, ext = line.partition("|rt=")
    assert header.startswith("CEF:0|Daredevil|Daredevil|")
    assert header.endswith("|8")
    assert "msg=DD-003 WFP filter | a\\=b\\nnext" in line
    assert "dhost=WIN11-LAB-02" in ext
    assert "cs2=DD-003" in ext


def test_rfc5424_wraps_cef_with_priority() -> None:
    sent: list[tuple[str, int, str, bytes]] = []
    sink = out.SyslogSink(SyslogOutput(name="siem", host="10.0.0.5"), lambda *a: sent.append(a))
    sink.send(alert(severity="critical"))
    host, port, proto, data = sent[0]
    assert (host, port, proto) == ("10.0.0.5", 514, "udp")
    assert data.startswith(b"<162>1 2026-11-09T12:00:00Z ")
    assert b" daredevil - opened - CEF:0|" in data
    json_sink = out.SyslogSink(SyslogOutput(name="j", host="h", format="rfc5424"), lambda *a: None)
    assert '"alert_id"' in json_sink.format(alert())


def test_webhook_payloads() -> None:
    slack = out.slack_payload(alert(previous_severity="medium"))
    assert slack["text"].endswith("(medium -> high)")
    assert ":red_circle:" in slack["blocks"][0]["text"]["text"]
    teams = out.teams_payload(alert())
    card = teams["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert {"title": "Host", "value": "WIN11-LAB-02"} in card["body"][1]["facts"]
    generic = out.generic_payload(alert(simulated=True))
    assert generic["source"] == "daredevil"
    assert generic["simulated"] is True
    assert "[SIMULATED" in out.headline(alert(simulated=True))


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://hooks.example.com/x", True),
        ("http://127.0.0.1:8080/hook", True),
        ("http://hooks.example.com/x", False),
        ("file:///etc/passwd", False),
    ],
)
def test_webhook_urls(url: str, ok: bool) -> None:
    if ok:
        assert out.check_url(url) == url
    else:
        with pytest.raises(ValueError, match="https"):
            out.check_url(url)


def test_build_sinks_reads_urls_from_env(tmp_path: Path) -> None:
    posted: list[tuple[str, bytes, int]] = []
    config = OutputsConfig(
        jsonl=Path("alerts.jsonl"),
        webhooks=[
            WebhookOutput(name="soc", format="slack", url_env="SOC_URL"),
            WebhookOutput(name="missing", url_env="NOPE"),
            WebhookOutput(name="plain", url_env="PLAIN_URL"),
        ],
        syslog=[SyslogOutput(name="siem", host="h")],
    )
    sinks, problems = out.build_sinks(
        config,
        env={"SOC_URL": "https://hooks.slack.example/T/B/x", "PLAIN_URL": "http://example.com"},
        post=lambda *a: posted.append(a),
        send=lambda *a: None,
        root=tmp_path,
    )
    assert [s.name for s in sinks] == ["jsonl", "webhook:soc", "syslog:siem"]
    assert problems == [
        "webhook missing: $NOPE is not set",
        "webhook plain: webhook URLs must be https:// (http:// only for loopback)",
    ]
    for sink in sinks:
        sink.send(alert())
    assert json.loads(posted[0][1])["text"].startswith("Daredevil incident opened")
    row = json.loads((tmp_path / "alerts.jsonl").read_text(encoding="utf-8"))
    assert row["alert_id"] == alert().alert_id


# --- loop ---------------------------------------------------------------------------------


class Recorder:
    def __init__(self, name: str, fail: int = 0) -> None:
        self.name = name
        self.fail = fail
        self.got: list[Alert] = []

    def send(self, a: Alert) -> None:
        if self.fail:
            self.fail -= 1
            raise OSError("unreachable")
        self.got.append(a)


def fixture(name: str) -> FixtureSource:
    settings = Settings()
    return FixtureSource(fixtures_dir(settings) / name, hostmap=settings.hostmap)


def test_run_once_retries_failed_delivery_and_exit_codes() -> None:
    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    source = fixture("log_clear")
    store = StateStore(":memory:")
    flaky, steady = Recorder("flaky", fail=1), Recorder("steady")
    end = source.time_range()[1]
    first = run_once(settings, source, detections, store, [flaky, steady], end)
    assert [a.kind for a in first.alerts] == ["opened", "heartbeat"]
    assert first.delivery_failures
    assert first.exit_code("high") == EXIT_OPEN
    assert first.exit_code("critical") == EXIT_OK
    assert store.outbox_size() == 2  # flaky keeps both, in order
    second = run_once(settings, source, detections, store, [flaky, steady], end)
    assert second.alerts == []
    assert [a.kind for a in flaky.got] == ["opened", "heartbeat"]  # retried, in order
    assert store.outbox_size() == 0
    report = RunReport(now=end, start=end, errors={"DD-001": "boom"})
    assert report.exit_code("high") == EXIT_ERRORS


def test_phase8_gate_simulated_week() -> None:
    """One alert per incident, a long blinding escalates, every output receives it all."""
    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    source = fixture("watch_week")
    store = StateStore(":memory:")
    sinks = [Recorder("jsonl"), Recorder("webhook"), Recorder("syslog")]
    end = source.time_range()[1]
    reports = replay(
        settings, source, detections, store, sinks,
        start=end - timedelta(hours=40), end=end, step=timedelta(hours=2),
    )  # fmt: skip
    alerts = [a for r in reports for a in r.alerts if a.kind != "heartbeat"]
    opened = [a for a in alerts if a.kind == "opened"]
    assert sorted(a.host_id or "" for a in opened) == ["WIN11-LAB-01", "WIN11-LAB-02"]
    assert [a.host_id for a in alerts if a.kind == "resolved"] == ["WIN11-LAB-01"]
    escalated = [a for a in alerts if a.kind == "escalated"]
    assert escalated
    assert escalated[-1].host_id == "WIN11-LAB-02"
    assert escalated[-1].severity == "critical"
    for sink in sinks:
        assert [a.alert_id for a in sink.got if a.kind != "heartbeat"] == [
            a.alert_id for a in alerts
        ]
        assert all(a.simulated for a in sink.got)
    assert all(not r.errors for r in reports)


# --- host groups --------------------------------------------------------------------------


def test_group_of_first_match_wins() -> None:
    groups = [
        HostGroup.model_validate({"name": "servers", "match": {"kinds": ["server"]}}),
        HostGroup.model_validate({"name": "lab", "match": {"hosts": ["win11-lab-*"]}}),
        HostGroup.model_validate({"name": "vip", "match": {"tags": ["vip"]}}),
    ]
    assert group_of(Host(host_id="SRV-01", kind="server"), groups) == "servers"
    assert group_of(Host(host_id="WIN11-LAB-02"), groups) == "lab"
    assert group_of(Host(host_id="CEO-PC", tags=("vip",)), groups) == "vip"
    assert group_of(Host(host_id="OTHER"), groups) == "default"


def test_group_overrides_are_limited_and_validated() -> None:
    with pytest.raises(ValueError, match="can't override"):
        HostGroup.model_validate({"name": "x", "match": {}, "overrides": {"kingpin": {}}})
    group = HostGroup.model_validate(
        {"name": "x", "match": {}, "overrides": {"heartbeat": {"min_windows": 6}}}
    )
    tuned = group_settings(Settings(), group)
    assert tuned.heartbeat.min_windows == 6
    assert tuned.heartbeat.window_minutes == 15
    bad = HostGroup.model_validate(
        {"name": "x", "match": {}, "overrides": {"heartbeat": {"min_windows": 0}}}
    )
    with pytest.raises(ValueError, match="min_windows"):
        group_settings(Settings(), bad)


def test_run_grouped_applies_group_thresholds() -> None:
    source = fixture("etw_quiet")
    detections = [d for d in load_detections(detections_dir(Settings())) if d.id == "DD-012"]
    start, end = source.time_range()[1] - timedelta(hours=24), source.time_range()[1]
    plain = run_detections(source, Settings(), detections, start, end)
    assert [f.host_id for f in plain.findings] == ["WIN11-LAB-02"]
    lenient = Settings.model_validate(
        {
            "host_groups": [
                {
                    "name": "lab02",
                    "match": {"hosts": ["WIN11-LAB-02"]},
                    "overrides": {"heartbeat": {"min_windows": 500}},
                }
            ]
        }
    )
    assert run_grouped(source, lenient, detections, start, end).findings == []


# --- CLI ----------------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "code"), [("log_clear", 4), ("laptop_sleep", 0)])
def test_cli_watch_once_exit_codes(tmp_path: Path, name: str, code: int) -> None:
    state = tmp_path / "w.sqlite"
    fx = str(fixtures_dir(Settings()) / name)
    result = runner.invoke(app, ["watch", "run", "--once", "--offline", fx, "--state", str(state)])
    assert result.exit_code == code, result.output
    status = runner.invoke(app, ["watch", "status", "--state", str(state)])
    assert status.exit_code == 0, status.output
    assert ("WIN11-LAB-02" in status.output) == (code == 4)


def test_cli_watch_test_without_outputs() -> None:
    result = runner.invoke(app, ["watch", "test"])
    assert result.exit_code == 0
    assert "no outputs configured" in result.output
