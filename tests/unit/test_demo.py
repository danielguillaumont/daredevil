"""`daredevil demo`, `hosts --demo` and `verdict --demo`: the §11 story, offline and labelled."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil import demo
from daredevil.cli import app
from daredevil.config import Settings, detections_dir
from daredevil.radar.api import default_offline, load_snapshot
from daredevil.radar.state import RadarSnapshot

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SIMULATED = "SIMULATED — fixture replay, not lab evidence"
runner = CliRunner()

N = len(list((detections_dir(Settings())).glob("DD-*")))
# Lab runs are real evidence committed in docs/scorecard.json, so read the count from there.
LAB_RUN = json.loads((Path(__file__).parents[2] / "docs" / "scorecard.json").read_text())["run"]


@pytest.fixture(autouse=True)
def offline_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture(scope="module")
def snap() -> RadarSnapshot:
    settings = Settings()
    return load_snapshot(settings, default_offline(settings), 24)


def test_beats_follow_the_story(snap: RadarSnapshot) -> None:
    beats = demo.find_beats(snap)
    assert beats.victim == "WIN11-LAB-02"
    assert beats.sleeper == "WIN11-LAB-01"
    assert beats.asleep is not None
    assert beats.calm.t < beats.asleep.t < beats.attack < beats.blinded.t
    assert f"{beats.attack:%H:%M}" == "14:02"
    assert {h.status for h in beats.calm.hosts} == {"ok"}
    status = {h.host_id: h.status for h in beats.blinded.hosts}
    assert status == {"WIN11-LAB-02": "blinded", "WIN11-LAB-01": "asleep", "SRV22-LAB-DC": "ok"}


def test_a_story_without_a_blinded_host_is_an_error() -> None:
    settings = Settings()
    quiet = load_snapshot(settings, FIXTURES / "laptop_sleep", 24)
    with pytest.raises(demo.DemoError):
        demo.find_beats(quiet)


def test_demo_command_tells_the_whole_story() -> None:
    result = runner.invoke(app, ["demo"])
    assert result.exit_code == 0, result.output
    out = result.output
    order = [
        SIMULATED,
        "Radar: every host, every sense",
        "WIN11-LAB-01 goes to sleep",
        "no alert",
        "KP-SILENCE-WFP on WIN11-LAB-02",
        "DD-003",
        "WIN11-LAB-02 is blinded",
        "DD-001",
        "BLINDED",
        "Verdict case file",
        "recommendations only",
        "network layer",
        f"{N} of {N} detected in fixture replay",
        f"{LAB_RUN} of {N} run in the lab",
    ]
    at = 0
    for text in order:  # each beat appears, in this order
        found = out.find(text, at)
        assert found >= 0, f"{text!r} missing after position {at}"
        at = found + len(text)


def test_demo_pace_sleeps_between_beats(snap: RadarSnapshot) -> None:
    from rich.console import Console

    from daredevil.verdict.casefile import bundle, offline_casefile

    beats = demo.find_beats(snap)
    pauses: list[float] = []
    demo.run(
        Console(record=True, width=120),
        snap,
        offline_casefile(bundle(snap, beats.case_id)),
        demo.load_scorecards(),
        pace=0.5,
        sleep=pauses.append,
    )
    assert pauses == [0.5] * 5  # six beats, a pause before each but the first


def test_hosts_and_verdict_commands() -> None:
    hosts = runner.invoke(app, ["hosts", "--demo"])
    assert hosts.exit_code == 0, hosts.output
    assert "BLINDED" in hosts.output  # LAB-02 is still blinded at the end of the day
    assert "WIN11-LAB-02: case C-" in hosts.output
    assert SIMULATED in hosts.output
    verdict = runner.invoke(app, ["verdict", "--demo", "--json"])
    assert verdict.exit_code == 0, verdict.output
    assert '"generated_by": "offline-fixture"' in verdict.output
    missing = runner.invoke(app, ["verdict", "C-nope", "--demo"])
    assert missing.exit_code == 2
