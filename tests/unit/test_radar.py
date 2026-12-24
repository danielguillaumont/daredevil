"""Radar state and API over the offline demo scenario (no Azure, no network)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from daredevil.config import Settings
from daredevil.models import Finding
from daredevil.radar import state
from daredevil.radar.api import (
    RadarService,
    allowed_hosts_for,
    create_app,
    default_offline,
    load_snapshot,
)
from daredevil.radar.state import RadarSnapshot

SETTINGS = Settings()
DEMO = default_offline(SETTINGS)


@pytest.fixture(scope="module")
def snap() -> RadarSnapshot:
    return load_snapshot(SETTINGS, DEMO, 24)


def frame_at(snap: RadarSnapshot, hhmm: str) -> dict[str, state.HostFrame]:
    hour, minute = (int(x) for x in hhmm.split(":"))
    for frame in snap.frames:
        if (frame.t.hour, frame.t.minute) == (hour, minute):
            return {h.host_id: h for h in frame.hosts}
    raise AssertionError(f"no frame at {hhmm}")


def lights(host: state.HostFrame) -> dict[str, str]:
    return {c.sense: c.light for c in host.cells}


def test_demo_story_frame_by_frame(snap: RadarSnapshot) -> None:
    assert snap.simulated
    assert len(snap.frames) == 96
    noon = frame_at(snap, "12:00")
    assert {h.status for h in noon.values()} == {"ok"}
    assert all(set(lights(h).values()) == {"green"} for h in noon.values())

    # 13:00 the laptop sleeps: every light grey, no alert.
    asleep = frame_at(snap, "13:30")["WIN11-LAB-01"]
    assert asleep.status == "asleep"
    assert set(lights(asleep).values()) == {"grey"}

    # 14:02 WFP block: DD-003 at once, EDR low but not yet explained.
    early = frame_at(snap, "14:15")["WIN11-LAB-02"]
    assert early.status == "alert"
    assert lights(early)["edr"] == "amber"

    # Two low windows later DD-001 fires: EDR red, every other sense still green.
    blind = frame_at(snap, "14:45")["WIN11-LAB-02"]
    assert blind.status == "blinded"
    assert lights(blind) == {
        "edr": "red",
        "eventlog": "green",
        "sysmon": "green",
        "network": "green",
        "dns": "green",
        "identity": "green",
    }
    assert frame_at(snap, "15:00")["WIN11-LAB-01"].status == "asleep"
    assert frame_at(snap, "17:00")["WIN11-LAB-01"].status == "ok"
    assert {h.status for h in (f.hosts[0] for f in snap.frames)} == {"ok"}  # the DC


def test_marks_hosts_and_cases(snap: RadarSnapshot) -> None:
    assert [(m.t.strftime("%H:%M"), m.detection_id) for m in snap.marks] == [
        ("14:02", "DD-003"),
        ("14:45", "DD-001"),
        ("14:45", "DD-002"),
    ]
    (case,) = snap.cases
    assert all(m.case_id == case.case_id for m in snap.marks)
    hosts = {h.host_id: h for h in snap.hosts}
    assert hosts["WIN11-LAB-02"].status == "blinded"
    assert hosts["WIN11-LAB-02"].max_severity == "critical"
    assert hosts["WIN11-LAB-02"].case_ids == (case.case_id,)
    assert hosts["WIN11-LAB-01"].case_ids == ()
    assert hosts["SRV22-LAB-DC"].max_severity is None
    assert snap.case(case.case_id) is case
    assert snap.case("C-nope") is None


def _finding(module: str, detection: str = "DD-002", silent: tuple[str, ...] = ()) -> Finding:
    t = datetime(2026, 11, 9, 14, 0, tzinfo=UTC)
    return Finding(
        detection_id=detection,
        title="t",
        host_id="H",
        severity="medium",
        confidence=0.9,
        family="kill",
        module=module,  # type: ignore[arg-type]
        attack=("T1685",),
        first_seen=t,
        last_seen=t,
        senses_silent=silent,
    )


def test_raised_at_waits_for_baseline_windows() -> None:
    step = timedelta(minutes=15)
    t = datetime(2026, 11, 9, 14, 0, tzinfo=UTC)
    assert state.raised_at(_finding("tripwire"), step, 2) == t
    assert state.raised_at(_finding("heartbeat"), step, 2) == t + 2 * step
    assert state.raised_at(_finding("echolocation"), step, 3) == t + 3 * step


def test_channel_silence_does_not_paint_the_whole_sense_red() -> None:
    finding = _finding(
        "heartbeat", "DD-012", ("eventlog:Microsoft-Windows-PowerShell/Operational",)
    )
    frame = state.host_frame("H", {}, [finding], SETTINGS)
    assert frame.status == "alert"
    assert "red" not in set(lights(frame).values())


@pytest.fixture(scope="module")
def client(snap: RadarSnapshot, tmp_path_factory: pytest.TempPathFactory) -> TestClient:
    web = tmp_path_factory.mktemp("web")
    (web / "assets").mkdir()
    (web / "index.html").write_text("<html>radar</html>", encoding="utf-8")
    (web / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    service = RadarService(SETTINGS, DEMO, snapshot=snap)
    app = create_app(SETTINGS, service=service, static_dir=web)
    return TestClient(app, base_url="http://127.0.0.1:8000")


def test_api_routes(client: TestClient, snap: RadarSnapshot) -> None:
    assert client.get("/api/health").json()["status"] == "ok"
    meta = client.get("/api/meta").json()
    assert meta["simulated"] is True
    assert meta["window_minutes"] == 15
    assert "WIN11-LAB-02" in meta["description"]

    hosts = client.get("/api/hosts").json()
    assert [h["host_id"] for h in hosts] == ["SRV22-LAB-DC", "WIN11-LAB-01", "WIN11-LAB-02"]
    frames = client.get("/api/frames").json()
    assert len(frames["frames"]) == 96
    assert len(frames["marks"]) == 3
    assert len(client.get("/api/findings").json()) == 3

    case_id = snap.cases[0].case_id
    assert client.get("/api/cases").json()[0]["case_id"] == case_id
    assert client.get(f"/api/cases/{case_id}").json()["host_id"] == "WIN11-LAB-02"
    assert client.get("/api/cases/C-nope").status_code == 404

    cards = client.get("/api/scorecard").json()
    committed = json.loads((Path(__file__).parents[2] / "docs" / "scorecard.json").read_text())
    assert cards["lab"]["run"] == committed["run"]
    assert cards["simulated"]["label"].startswith("SIMULATED")


def test_api_is_read_only_and_serves_the_spa(client: TestClient) -> None:
    app = client.app
    assert isinstance(app, FastAPI)
    routes = [r for r in app.routes if isinstance(r, APIRoute)]
    assert len(routes) >= 10
    for route in routes:
        assert route.methods <= {"GET", "HEAD"}, route.path
    for path in ("/api/hosts", "/api/cases", "/api/scorecard", "/api/verdict/x"):
        assert client.post(path).status_code == 405
    assert client.get("/").text == "<html>radar</html>"
    assert client.get("/cases/C-123").text == "<html>radar</html>"  # client-side route
    assert client.get("/assets/app.js").text == "console.log(1)"
    # Encoded so the HTTP client doesn't normalise it away: the server sees "../".
    for path in ("/%2e%2e/pyproject.toml", "/..%2fpyproject.toml", "/%2e%2e/%2e%2e/README.md"):
        response = client.get(path)
        assert response.text == "<html>radar</html>", path


def test_host_header_must_name_this_machine(client: TestClient) -> None:
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/health", headers={"host": "localhost:8000"}).status_code == 200
    rebind = client.get("/api/health", headers={"host": "attacker.example"})
    assert rebind.status_code == 400
    assert allowed_hosts_for("127.0.0.1") == ("127.0.0.1", "localhost")
    assert allowed_hosts_for("radar.lab.internal")[-1] == "radar.lab.internal"
    assert allowed_hosts_for("0.0.0.0") == ("*",)


def test_service_builds_lazily_once(monkeypatch: pytest.MonkeyPatch, snap: RadarSnapshot) -> None:
    calls: list[Path | None] = []

    def fake(settings: Settings, offline: Path | None, since: float) -> RadarSnapshot:
        calls.append(offline)
        return snap

    monkeypatch.setattr("daredevil.radar.api.load_snapshot", fake)
    service = RadarService(SETTINGS, DEMO)
    assert calls == []
    assert service.snapshot() is service.snapshot()
    assert calls == [DEMO]


TOKEN = "t" * 40


def test_token_is_required_off_loopback() -> None:
    from daredevil.radar.api import TokenError, require_token

    assert require_token("127.0.0.1", None, 32) is None
    assert require_token("0.0.0.0", TOKEN, 32) == TOKEN
    with pytest.raises(TokenError, match="blind-spot map"):
        require_token("0.0.0.0", None, 32)
    with pytest.raises(TokenError, match="at least 32"):
        require_token("127.0.0.1", "short", 32)


def test_api_token_guards_every_api_route_but_health(tmp_path: Path) -> None:
    app = create_app(Settings(), DEMO, token=TOKEN, static_dir=tmp_path)
    client = TestClient(app, base_url="http://127.0.0.1")
    assert client.get("/api/health").status_code == 200
    refused = client.get("/api/hosts")
    assert refused.status_code == 401
    assert refused.headers["www-authenticate"] == "Bearer"
    assert client.get("/api/hosts", headers={"Authorization": "Bearer nope"}).status_code == 401
    ok = client.get("/api/hosts", headers={"Authorization": f"Bearer {TOKEN}"})
    assert ok.status_code == 200
    assert client.get("/auth?t=wrong").status_code == 401
    signed_in = client.get(f"/auth?t={TOKEN}", follow_redirects=False)
    assert signed_in.status_code == 303
    assert "httponly" in signed_in.headers["set-cookie"].lower()
    assert client.get("/api/hosts").status_code == 200  # the cookie now rides along


def test_serve_refuses_to_expose_the_api_without_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from daredevil.cli import app as cli

    monkeypatch.delenv("DAREDEVIL_API_TOKEN", raising=False)
    result = CliRunner().invoke(cli, ["serve", "--host", "0.0.0.0"])
    assert result.exit_code == 2
    assert "refusing to serve" in result.output
