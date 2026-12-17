import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil.cli import app, parse_duration
from daredevil.config import Settings
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.sources import FixtureSource
from tests.unit.test_registry import make_detection

T0 = datetime(2026, 11, 2, tzinfo=UTC)
END = T0 + timedelta(hours=4)


@pytest.fixture
def fixture_dir(tmp_path: Path) -> Path:
    d = tmp_path / "fx"
    d.mkdir()
    (d / "manifest.yaml").write_text(
        f"name: fx\nstart: '{T0.isoformat()}'\nend: '{END.isoformat()}'\n", encoding="utf-8"
    )
    hosts = [{"host_id": "WIN11-LAB-01"}, {"host_id": "WIN11-LAB-02", "tags": ["daredevil-ignore"]}]
    (d / "hosts.jsonl").write_text("\n".join(json.dumps(h) for h in hosts), encoding="utf-8")
    events = [
        {
            "time": (T0 + timedelta(hours=h)).isoformat(),
            "host_id": host,
            "table": "SecurityEvent",
            "event_id": 1102,
        }
        for h, host in [(0, "WIN11-LAB-01"), (3, "WIN11-LAB-01"), (3, "WIN11-LAB-02")]
    ]
    (d / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    return d


@pytest.fixture
def det_dir(tmp_path: Path) -> Path:
    root = tmp_path / "detections"
    make_detection(root)
    return root


def test_hunt_window_defaults_to_source_end(fixture_dir: Path) -> None:
    src = FixtureSource(fixture_dir)
    assert hunt_window(src, timedelta(hours=2)) == (END - timedelta(hours=2), END)
    now = END + timedelta(days=1)
    assert hunt_window(src, timedelta(hours=1), now=now)[1] == now


def test_runner_filters_window_host_and_suppressions(fixture_dir: Path, det_dir: Path) -> None:
    src = FixtureSource(fixture_dir)
    dets = load_detections(det_dir)
    # LAB-02 carries the daredevil-ignore tag in telemetry: that suppresses nothing (DD-014).
    tagged = run_detections(src, Settings(), dets, END - timedelta(hours=2), END)
    assert sorted(f.host_id for f in tagged.findings) == ["WIN11-LAB-01", "WIN11-LAB-02"]
    assert tagged.suppressed == []

    suppress = Settings(
        suppressions=[
            {
                "host_id": "win11-lab-02",
                "owner": "dan",
                "reason": "rebuild",
                "expires": END + timedelta(hours=1),
            },
            {"host_id": "WIN11-LAB-01", "owner": "dan", "reason": "old", "expires": T0},
        ]
    )
    result = run_detections(src, suppress, dets, END - timedelta(hours=2), END)
    # The 00:00 event is outside the window; LAB-02 is suppressed in config until END + 1h.
    assert [(f.host_id, f.first_seen.hour) for f in result.findings] == [("WIN11-LAB-01", 3)]
    assert [f.host_id for f in result.suppressed] == ["WIN11-LAB-02"]
    assert result.detections_run == ["DD-900"]
    assert result.simulated is True
    assert len(result.expired_suppressions) == 1
    assert "WIN11-LAB-01 (owner dan" in result.expired_suppressions[0]

    after = run_detections(src, suppress, dets, END - timedelta(hours=2), END + timedelta(hours=2))
    assert after.suppressed == []
    assert len(after.expired_suppressions) == 2

    scoped = Settings(
        suppressions=[
            {
                "host_id": "WIN11-LAB-02",
                "owner": "dan",
                "reason": "only DD-999",
                "expires": END + timedelta(days=1),
                "detections": ["DD-999"],
            }
        ]
    )
    assert run_detections(src, scoped, dets, END - timedelta(hours=2), END).suppressed == []

    only_02 = run_detections(src, Settings(), dets, T0, END, host_id="WIN11-LAB-02")
    assert [f.host_id for f in only_02.findings] == ["WIN11-LAB-02"]

    maint = Settings(
        maintenance_windows=[
            {"host_id": "*", "start": T0 + timedelta(hours=2), "end": END, "reason": "patch"}
        ]
    )
    windowed = run_detections(src, maint, dets, T0, END)
    assert [f.first_seen.hour for f in windowed.findings] == [0]


def test_suppression_needs_one_host_owner_and_reason() -> None:
    with pytest.raises(ValueError, match="one host"):
        Settings(suppressions=[{"host_id": "*", "owner": "a", "reason": "b", "expires": END}])
    with pytest.raises(ValueError, match="owner"):
        Settings(suppressions=[{"host_id": "H", "owner": "", "reason": "b", "expires": END}])


def test_runner_captures_or_raises_errors(fixture_dir: Path, det_dir: Path) -> None:
    (det_dir / "DD-900-test" / "reference.py").write_text(
        "def detect(ctx):\n    raise RuntimeError('boom')\n", encoding="utf-8"
    )
    make_detection(det_dir, det_id="DD-930", slug="other")
    (det_dir / "DD-930-other" / "reference.py").write_text(
        "def detect(ctx):\n    raise RuntimeError('boom2')\n", encoding="utf-8"
    )
    dets = [d for d in load_detections(det_dir) if d.id == "DD-930"]
    src = FixtureSource(fixture_dir)
    result = run_detections(src, Settings(), dets, T0, END)
    assert "boom2" in result.errors["DD-930"]
    with pytest.raises(RuntimeError):
        run_detections(src, Settings(), dets, T0, END, raise_errors=True)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("90m", timedelta(minutes=90)),
        ("24h", timedelta(hours=24)),
        ("7d", timedelta(days=7)),
        ("6", timedelta(hours=6)),
    ],
)
def test_parse_duration(text: str, expected: timedelta) -> None:
    assert parse_duration(text) == expected


def test_parse_duration_rejects_garbage() -> None:
    with pytest.raises(Exception, match="invalid duration"):
        parse_duration("soon")


def test_cli_hunt_and_validate(
    fixture_dir: Path, det_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DAREDEVIL_PATHS__DETECTIONS", str(det_dir))
    runner = CliRunner()
    table = runner.invoke(app, ["hunt", "--offline", str(fixture_dir), "--since", "4h"])
    assert table.exit_code == 0, table.output
    assert "3 finding" in table.output
    assert "SIMULATED" in table.output

    raw = runner.invoke(app, ["hunt", "--offline", str(fixture_dir), "--json"])
    assert raw.exit_code == 0
    assert json.loads(raw.stdout)["findings"][0]["detection_id"] == "DD-900"

    assert runner.invoke(app, ["hunt"]).exit_code == 2
    ok = runner.invoke(app, ["detections", "validate", str(det_dir)])
    assert ok.exit_code == 0
    listed = runner.invoke(app, ["detections", "list"])
    assert "DD-900" in listed.output
    (det_dir / "DD-900-test" / "README.md").unlink()
    assert runner.invoke(app, ["detections", "validate", str(det_dir)]).exit_code == 1


def test_cli_hunt_reports_errors(
    fixture_dir: Path, det_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (det_dir / "DD-900-test" / "reference.py").write_text(
        "def detect(ctx):\n    raise RuntimeError('kaboom')\n", encoding="utf-8"
    )
    make_detection(det_dir, det_id="DD-940", slug="err")
    (det_dir / "DD-940-err" / "reference.py").write_text(
        "def detect(ctx):\n    raise RuntimeError('kaboom')\n", encoding="utf-8"
    )
    (det_dir / "DD-900-test").rename(det_dir.parent / "parked")
    monkeypatch.setenv("DAREDEVIL_PATHS__DETECTIONS", str(det_dir))
    result = CliRunner().invoke(app, ["hunt", "--offline", str(fixture_dir)])
    assert result.exit_code == 3
