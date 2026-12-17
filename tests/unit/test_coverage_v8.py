"""v8 coverage map: inventory, per-host coverage, rule health, the Navigator layer, DD-030 and
the Phase 11 gate (every blind spot in a scenario with a missing host and a missing table)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import Settings, detections_dir, fixtures_dir
from daredevil.coverage import health, inventory, navigator
from daredevil.coverage.report import CoverageReport, SenseSeen, build_report, classify
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.sources import kql
from daredevil.sources.fixture import FixtureSource
from daredevil.sources.loganalytics import LogAnalyticsSource

from .test_loganalytics import FakeRunner

END = datetime(2026, 11, 10, tzinfo=UTC)
runner = CliRunner()


def source(fixture: str) -> FixtureSource:
    return FixtureSource(fixtures_dir(Settings()) / fixture)


def report(fixture: str) -> CoverageReport:
    settings = Settings()
    src = source(fixture)
    path = inventory.inventory_path(settings, src)
    expected = inventory.load_inventory(path) if path else []
    start, end = src.time_range()
    detections = load_detections(detections_dir(settings))
    return build_report(src, settings, detections, start, end, expected, None)


def hunt(fixture: str, settings: Settings | None = None) -> set[tuple[str, str]]:
    settings = settings or Settings()
    src = FixtureSource(fixtures_dir(settings) / fixture, hostmap=settings.hostmap)
    start, end = hunt_window(src, timedelta(hours=src.manifest.hunt_hours))
    detections = load_detections(detections_dir(settings))
    result = run_detections(src, settings, detections, start, end, raise_errors=True)
    return {(f.detection_id, f.host_id) for f in result.findings}


# --- Phase 11 gate --------------------------------------------------------------------------


def test_gate_coverage_names_every_blind_spot() -> None:
    rep = report("coverage_gaps")
    status = {h.host_id: h for h in rep.hosts}
    assert status["WIN11-LAB-03"].status == "no_edr"  # the missing host
    assert status["SRV19-OLD"].status == "never_seen"  # the stale inventory row
    assert status["WIN11-LAB-01"].status == "partial"
    assert status["WIN11-LAB-01"].missing == ["sysmon"]
    assert rep.tables["SecurityEvent"].status == "missing"  # the missing table
    spots = "\n".join(rep.blind_spots())
    for needle in ("WIN11-LAB-03", "SRV19-OLD", "WIN11-LAB-01: no sysmon", "table SecurityEvent"):
        assert needle in spots
    # A rule that reads only the missing table is dead; one with alternatives is degraded.
    rules = {r.detection_id: r for r in rep.rules}
    assert rules["DD-010"].status == "dead"
    assert rules["DD-016"].status == "degraded"
    assert ("DD-030", "WIN11-LAB-03") in hunt("coverage_gaps")


def test_a_healthy_lab_has_no_host_blind_spots() -> None:
    rep = report("inventory_stale")
    assert [h.host_id for h in rep.hosts if h.status != "covered"] == ["SRV19-OLD"]
    assert rep.tables["SecurityEvent"].status == "fresh"


# --- DD-030 -------------------------------------------------------------------------------------


def test_dd030_fires_on_the_unmanaged_host_only() -> None:
    assert {d for d in hunt("never_heard") if d[0] == "DD-030"} == {("DD-030", "WIN11-LAB-03")}
    assert not {d for d, _ in hunt("inventory_stale")} & {"DD-030"}
    assert not {d for d, _ in hunt("baseline")} & {"DD-030"}


def test_dd030_needs_enough_activity() -> None:
    patient = Settings.model_validate({"coverage": {"never_heard_min_windows": 10_000}})
    assert "DD-030" not in {d for d, _ in hunt("never_heard", patient)}


def test_dd030_reads_a_configured_inventory(tmp_path: Path) -> None:
    inv = tmp_path / "hosts.csv"
    inv.write_text("hostname\nwin11-lab-03.lab.daredevil.local\n", encoding="utf-8")
    settings = Settings.model_validate({"coverage": {"inventory": str(inv)}})
    assert ("DD-030", "WIN11-LAB-03") in hunt("never_heard", settings)


# --- inventory ----------------------------------------------------------------------------------


def test_inventory_csv_columns_and_dedupe(tmp_path: Path) -> None:
    path = tmp_path / "inv.csv"
    path.write_text(
        "\ufeffDisplayName,Owner,OperatingSystem\nwin11-a.corp.example,ops,Windows\n"
        "WIN11-A,dup,Windows\n,,\nSRV-B,,Windows Server\n",
        encoding="utf-8",
    )
    hosts = inventory.load_inventory(path)
    assert [(h.host_id, h.owner, h.os) for h in hosts] == [
        ("WIN11-A", "ops", "Windows"),
        ("SRV-B", None, "Windows Server"),
    ]


def test_inventory_entra_export_skips_disabled_devices(tmp_path: Path) -> None:
    path = tmp_path / "devices.json"
    path.write_text(
        json.dumps(
            {
                "value": [
                    {"displayName": "WIN11-A", "operatingSystem": "Windows"},
                    {"displayName": "OLD-B", "accountEnabled": False},
                    "PLAIN-C",
                ]
            }
        ),
        encoding="utf-8",
    )
    assert [h.host_id for h in inventory.load_inventory(path)] == ["WIN11-A", "PLAIN-C"]


@pytest.mark.parametrize(
    ("name", "text", "match"),
    [
        ("bad.csv", "owner\nops\n", "no host column"),
        ("bad.json", "{not json", "not valid JSON"),
        ("bad.json", '{"value": 3}', "expected a list"),
    ],
)
def test_inventory_errors(tmp_path: Path, name: str, text: str, match: str) -> None:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    with pytest.raises(inventory.InventoryError, match=match):
        inventory.load_inventory(path)
    with pytest.raises(inventory.InventoryError, match="can't read"):
        inventory.load_inventory(tmp_path / "missing.csv")


def test_classify() -> None:
    def seen(**counts: int) -> dict[str, SenseSeen]:
        return {
            s: SenseSeen(events=counts.get(s, 0))
            for s in ("edr", "eventlog", "sysmon", "network", "dns", "identity")
        }

    local = ["edr", "eventlog", "sysmon"]
    assert classify(seen(), local)[0] == "never_seen"
    assert classify(seen(dns=3), local) == ("no_edr", ["edr", "eventlog", "sysmon"])
    assert classify(seen(edr=1, eventlog=1), local) == ("partial", ["sysmon"])
    assert classify(seen(edr=1, eventlog=1, sysmon=1), local) == ("covered", [])


# --- rule health ------------------------------------------------------------------------------


def test_tables_in_ignores_comments_and_unknown_names() -> None:
    query = "// SecurityEvent in a comment\nDeviceProcessEvents | join (Event) on X | MyTable"
    assert health.tables_in(query) == ["DeviceProcessEvents", "Event"]


def test_every_detection_reads_at_least_one_known_table() -> None:
    for detection in load_detections(detections_dir(Settings())):
        assert health.detection_tables(detection), detection.id


def test_table_health_grades_freshness() -> None:
    tables = health.table_health(
        {"A": END - timedelta(hours=1), "B": END - timedelta(days=3), "C": None}, END, 24
    )
    assert {k: v.status for k, v in tables.items()} == {
        "A": "fresh",
        "B": "stale",
        "C": "missing",
    }


def test_loganalytics_table_freshness() -> None:
    t = datetime(2026, 11, 9, 15, tzinfo=UTC)
    fake = FakeRunner({"summarize LastSeen": [{"Table": "SecurityEvent", "LastSeen": t}]})
    src = LogAnalyticsSource("ws", runner=fake, now=END)
    last = src.table_freshness(["SecurityEvent", "Event", "bad name;"], t, END)
    assert last == {"SecurityEvent": t, "Event": None, "bad name;": None}
    sent = fake.queries[-1]
    assert "bad name" not in sent
    assert sent == kql.table_freshness_query(["SecurityEvent", "Event", "bad name;"])


# --- Navigator layer ------------------------------------------------------------------------


def test_layer_scores_techniques_by_best_evidence(tmp_path: Path) -> None:
    detections = load_detections(detections_dir(Settings()))
    (tmp_path / "scorecard-simulated.json").write_text(
        json.dumps({"rows": [{"detection_id": "DD-010", "status": "detected"}]}),
        encoding="utf-8",
    )
    (tmp_path / "scorecard-recorded.json").write_text(
        json.dumps({"rows": [{"fired": ["DD-009"]}]}), encoding="utf-8"
    )
    (tmp_path / "scorecard.json").write_text(
        json.dumps({"rows": [{"detection_id": "DD-005", "status": "detected"}]}),
        encoding="utf-8",
    )
    tiers = navigator.evidence_tiers(detections, tmp_path)
    assert (tiers["DD-005"], tiers["DD-009"], tiers["DD-010"], tiers["DD-030"]) == (
        "lab",
        "recorded",
        "simulated",
        "written",
    )
    data = navigator.layer(detections, tiers, "20.1")
    assert data["versions"]["attack"] == "20"
    scores = {t["techniqueID"]: t["score"] for t in data["techniques"]}
    assert scores["T1685"] == navigator.TIER_SCORE["lab"]  # DD-005 is one of many T1685 rules
    assert "T1685.001" in scores
    assert all(1 <= score <= 4 for score in scores.values())


def test_committed_layer_is_current() -> None:
    result = runner.invoke(app, ["export", "layer", "--check"])
    assert result.exit_code == 0, result.output


# --- CLI ----------------------------------------------------------------------------------------


def test_coverage_cli_json_markdown_and_strict(tmp_path: Path) -> None:
    fixture = str(fixtures_dir(Settings()) / "coverage_gaps")
    md = tmp_path / "coverage.md"
    result = runner.invoke(
        app, ["coverage", "--offline", fixture, "--json", "--markdown", str(md), "--strict"]
    )
    assert result.exit_code == 1  # blind spots under --strict
    data = json.loads(result.output)
    assert data["simulated"] is True
    assert any("WIN11-LAB-03" in s for s in data["blind_spots"])
    assert "| WIN11-LAB-03 | no_edr |" in md.read_text(encoding="utf-8")
    plain = runner.invoke(app, ["coverage", "--offline", fixture])
    assert plain.exit_code == 0
    assert "blind spot" in plain.output


def test_coverage_cli_reports_a_bad_inventory(tmp_path: Path) -> None:
    bad = tmp_path / "inv.csv"
    bad.write_text("owner\nx\n", encoding="utf-8")
    fixture = str(fixtures_dir(Settings()) / "baseline")
    result = runner.invoke(app, ["coverage", "--offline", fixture, "--inventory", str(bad)])
    assert result.exit_code == 2
