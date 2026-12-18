"""v10 platform: EDR vendor profiles, the generic NDJSON source and its exporter, and the
Phase 13 gate (a non-Defender profile runs the Tripwire suite offline)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import EdrConfig, NdjsonConfig, Settings, detections_dir, fixtures_dir
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import HuntResult, hunt_window, run_detections
from daredevil.ndjson_export import export
from daredevil.products import load_catalog
from daredevil.profiles import (
    UnknownProfileError,
    active_profile,
    check_catalog,
    load_profiles,
    split,
)
from daredevil.sources import FixtureSource, NdjsonSource, open_source
from daredevil.sources.fixture import FixtureError
from daredevil.sources.ndjson import host_key, is_ndjson_export, load_mapping, map_row, parse_time

SETTINGS = Settings()
DETECTIONS = load_detections(detections_dir(SETTINGS))
FIXTURES = fixtures_dir(SETTINGS)
FALCON = FIXTURES / "ndjson" / "falcon_blinded"
DEFENDER_ONLY = {
    "DD-004", "DD-005", "DD-006", "DD-014", "DD-020",
    "DD-021", "DD-022", "DD-024", "DD-028", "DD-029",
}  # fmt: skip
runner = CliRunner()


def with_profile(profile: str) -> Settings:
    return SETTINGS.model_copy(update={"edr": EdrConfig(profile=profile)})


def hunt(source: FixtureSource, settings: Settings = SETTINGS, hours: float = 24) -> HuntResult:
    start, end = hunt_window(source, timedelta(hours=hours))
    return run_detections(source, settings, DETECTIONS, start, end, raise_errors=True)


def found(result: HuntResult) -> set[tuple[str, str]]:
    return {(f.detection_id, f.host_id) for f in result.findings}


# --------------------------------------------------------------------------- profiles


def test_profiles_name_known_products() -> None:
    assert check_catalog() == []
    assert {"mde", "crowdstrike", "sentinelone", "sophos", "elastic"} <= set(load_profiles())


def test_crowdstrike_and_sophos_are_in_the_catalog() -> None:
    catalog = load_catalog()
    assert catalog.binary_in(r"C:\Program Files\CrowdStrike\CSFalconService.exe")
    assert catalog.service("CSAgent") == "CrowdStrike Falcon"
    assert catalog.service("Sophos Health Service") == "Sophos Endpoint / Intercept X"
    assert catalog.is_edr_domain("ts01-b.cloudsink.net")


def test_defender_profile_runs_everything_others_skip_defender_scope() -> None:
    run, skipped = split(DETECTIONS, load_profiles()["mde"])
    assert skipped == []
    assert len(run) == len(DETECTIONS)
    for name in ("crowdstrike", "sentinelone", "sophos", "elastic"):
        _, skipped = split(DETECTIONS, load_profiles()[name])
        assert {d.id for d in skipped} == DEFENDER_ONLY


def test_unknown_profile_is_refused() -> None:
    with pytest.raises(UnknownProfileError, match="known: "):
        active_profile(with_profile("nope"))
    result = runner.invoke(
        app, ["hunt", "--offline", str(FIXTURES / "baseline"), "--profile", "nope"]
    )
    assert result.exit_code == 2


def test_profiles_command_lists_skips() -> None:
    result = runner.invoke(app, ["profiles"])
    assert result.exit_code == 0, result.output
    assert "crowdstrike" in result.output
    assert "DD-005" in result.output


# --------------------------------------------------------------------------- NDJSON source


def test_ecs_mapping_reads_winlogbeat_rows() -> None:
    row = {
        "@timestamp": "2026-11-09T15:20:44Z",
        "host": {"name": "win11-lab-02.lab.local"},
        "winlog": {
            "channel": "Security",
            "event_id": 1102,
            "provider_name": "Microsoft-Windows-Eventlog",
            "event_data": {"SubjectUserName": "labadmin"},
        },
    }
    mapped = map_row(load_mapping("ecs"), row)
    assert mapped is not None
    sense, event = mapped
    assert (sense, event.table, event.event_id, event.host_id) == (
        "eventlog",
        "SecurityEvent",
        1102,
        "WIN11-LAB-02",
    )
    assert event.fields["SubjectUserName"] == "labadmin"
    sysmon = {**row, "winlog": {**row["winlog"], "channel": "Microsoft-Windows-Sysmon/Operational"}}
    assert map_row(load_mapping("ecs"), sysmon)[0] == "sysmon"  # type: ignore[index]
    edr = {
        "@timestamp": 1_762_700_000_000,
        "host": {"name": "x"},
        "event": {"module": "crowdstrike"},
    }
    assert map_row(load_mapping("ecs"), edr)[0] == "edr"  # type: ignore[index]
    assert map_row(load_mapping("ecs"), {"@timestamp": "2026-11-09T00:00:00Z"}) is None


@pytest.mark.parametrize(
    ("module", "is_edr"),
    [
        ("crowdstrike", True),
        ("sentinel_one", True),
        ("sophos_central", True),  # Sophos Central (endpoint) integration
        ("endpoint", True),  # Elastic Defend
        ("sophos", False),  # Sophos XG/UTM firewall integration, not an EDR
    ],
)
def test_ecs_edr_modules_match_the_elastic_integrations(module: str, is_edr: bool) -> None:
    row = {"@timestamp": 1_762_700_000_000, "host": {"name": "x"}, "event": {"module": module}}
    mapped = map_row(load_mapping("ecs"), row)
    assert (mapped is not None and mapped[0] == "edr") is is_edr


def test_splunk_mapping_uses_flat_fields() -> None:
    row = {
        "_time": str(int(datetime(2026, 11, 9, 15, 20, 44, tzinfo=UTC).timestamp())),
        "host": "WIN11-LAB-02",
        "LogName": "System",
        "EventCode": "7036",
        "SourceName": "Service Control Manager",
        "param1": "CrowdStrike Falcon Sensor Service",
        "param2": "stopped",
    }
    sense, event = map_row(load_mapping("splunk"), row)  # type: ignore[misc]
    assert (sense, event.table, event.event_id) == ("eventlog", "Event", 7036)
    assert event.fields["param2"] == "stopped"
    assert event.time == datetime(2026, 11, 9, 15, 20, 44, tzinfo=UTC)


def test_time_and_host_parsing() -> None:
    assert parse_time(1_762_700_000_000) == parse_time(1_762_700_000)
    assert parse_time("2026-11-09T10:00:00").tzinfo is not None
    assert host_key("win11-lab-02.lab.local") == "WIN11-LAB-02"
    assert host_key("10.0.0.5") == "10.0.0.5"
    with pytest.raises(FixtureError, match="built in"):
        load_mapping("nope")


def test_summary_rows_narrow_and_wide(tmp_path: Path) -> None:
    rows = [
        {"window_start": "2026-11-09T10:00:00Z", "host": "a.lab", "sense": "edr", "count": 7},
        {"window_start": "2026-11-09T10:05:00Z", "host": "A", "sense": "edr", "count": 3},
        {"window_start": "2026-11-09T10:15:00Z", "host": "a", "channel": "Security", "count": 4},
        {
            "window_start": "2026-11-09T10:30:00Z",
            "host": "b",
            "senses": {"dns": 2},
            "channels": {"System": 1},
        },
        {"something": "else"},
    ]
    (tmp_path / "x.ndjson").write_text("".join(json.dumps(r) + "\n" for r in rows))
    src = NdjsonSource(tmp_path)
    assert src.unmapped == 1
    assert src.rows == 5
    assert [h.host_id for h in src.hosts()] == ["A", "B"]
    start, end = src.time_range()
    edr = {
        r.window_start: r.event_count for r in src.readings(start, end, host_id="A", senses=["edr"])
    }
    assert edr[datetime(2026, 11, 9, 10, tzinfo=UTC)] == 10
    channels = src.readings(start, end, host_id="A", by_channel=True)
    assert sum(r.event_count for r in channels if r.channel == "Security") == 4
    assert src.name == f"ndjson:{tmp_path.name}"
    assert not src.simulated


def test_empty_or_unmapped_export_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "x.ndjson").write_text('{"nothing": 1}\n')
    with pytest.raises(FixtureError, match="no rows mapped"):
        NdjsonSource(tmp_path)


def test_open_source_picks_ndjson_for_exports() -> None:
    assert is_ndjson_export(FALCON)
    assert not is_ndjson_export(FIXTURES / "baseline")
    assert isinstance(open_source(SETTINGS, FALCON), NdjsonSource)
    assert not isinstance(open_source(SETTINGS, FIXTURES / "baseline"), NdjsonSource)


@pytest.mark.parametrize("scenario", ["blinded_wfp", "log_clear", "svc_stop"])
def test_export_round_trip_finds_the_same(scenario: str, tmp_path: Path) -> None:
    fixture = FixtureSource(FIXTURES / scenario)
    for name, text in export(fixture, name=scenario).items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    back = NdjsonSource(tmp_path)
    assert back.simulated
    assert back.unmapped == 0
    hours = fixture.manifest.hunt_hours
    mde_only = {d for d, _ in found(hunt(fixture, hours=hours))} & {"DD-014", "DD-029", "DD-028"}
    assert found(hunt(back, hours=hours)) == {
        (d, h) for d, h in found(hunt(fixture, hours=hours)) if d not in mde_only
    }


def test_cli_export_ndjson(tmp_path: Path) -> None:
    result = runner.invoke(app, ["export", "ndjson", str(FIXTURES / "log_clear"), str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "counts.ndjson").is_file()
    assert (tmp_path / "events.ndjson").is_file()


# --------------------------------------------------------------------------- gate


def test_gate_crowdstrike_profile_runs_the_tripwire_suite_offline() -> None:
    """Phase 13 gate: a Falcon estate exported from Elastic, hunted under the crowdstrike
    profile. Every expected finding, nothing else, and no Defender-only rule runs."""
    expect = yaml.safe_load((FALCON / "expect.yaml").read_text(encoding="utf-8"))
    settings = with_profile(expect["profile"])
    source = open_source(settings, FALCON)
    result = hunt(source, settings)
    wanted = {(e["detection"], e["host"]) for e in expect["expect"]}
    assert found(result) == wanted
    assert set(result.not_applicable) == DEFENDER_ONLY
    assert not set(result.detections_run) & DEFENDER_ONLY
    tripwire = {d for d, _ in wanted} & {"DD-003", "DD-008", "DD-009", "DD-010"}
    assert tripwire == {"DD-003", "DD-008", "DD-009", "DD-010"}


def test_gate_cli_json_reports_profile() -> None:
    result = runner.invoke(
        app, ["hunt", "--offline", str(FALCON), "--profile", "crowdstrike", "--json"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["profile"] == "crowdstrike"
    assert payload["source"] == "ndjson:falcon_blinded"
    assert set(payload["not_applicable"]) == DEFENDER_ONLY


def test_ndjson_config_window(tmp_path: Path) -> None:
    rows = [{"window_start": "2026-11-09T10:20:00Z", "host": "a", "sense": "edr", "count": 1}]
    (tmp_path / "x.jsonl").write_text(json.dumps(rows[0]) + "\n")
    src = NdjsonSource(tmp_path, NdjsonConfig(window_minutes=60))
    assert src.window_minutes == 60
    assert src.time_range()[0] == datetime(2026, 11, 9, 10, tzinfo=UTC)


# --------------------------------------------------------------------------- supply chain


def test_container_image_carries_what_offline_mode_needs() -> None:
    root = FIXTURES.parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    for path in ("detections", "tests/fixtures", "lab/emulations", "evals", "pyproject.toml"):
        assert f" {path}" in dockerfile, path
    assert "USER daredevil" in dockerfile
    assert "uv sync --locked --no-dev" in dockerfile


def test_release_attaches_sbom_and_attests_provenance() -> None:
    release = (FIXTURES.parents[1] / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )
    assert release.count("uses: actions/attest@v4") == 4
    assert "cyclonedx-py environment" in release
    assert "push-to-registry: true" in release
    assert "id-token: write" in release
