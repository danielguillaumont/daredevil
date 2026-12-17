"""Public recordings: importers, the pinned catalog, the RECORDED scorecard and `import`."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import RecordedConfig, Settings, load_settings, project_root
from daredevil.detections.registry import load_detections
from daredevil.recorded import catalog as rc
from daredevil.recorded.fixture import write_fixture
from daredevil.recorded.importers import (
    evtx_record,
    otrf_record,
    read_otrf,
    read_recording,
    short_host,
)
from daredevil.recorded.source import RecordedSource
from daredevil.sources.fixture import FixtureSource

runner = CliRunner()
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def otrf_rows() -> list[dict[str, object]]:
    """A tiny OTRF-shaped recording: a payload creates the MiniNt key (fires DD-025)."""
    base = {
        "Hostname": "WORKSTATION5.theshire.local",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "SourceName": "Microsoft-Windows-Sysmon",
        "Image": "C:\\Users\\pgustavo\\payload.exe",
    }
    return [
        {
            **base,
            "EventID": 12,
            "@timestamp": "2020-10-20T03:13:44.211Z",
            "EventType": "CreateKey",
            "TargetObject": "HKLM\\System\\CurrentControlSet\\Control\\MiniNt",
            "Message": "Registry object added or deleted",
        },
        {
            "Hostname": "WORKSTATION5.theshire.local",
            "Channel": "Security",
            "EventID": 4688,
            "TimeCreated": "2020-10-20 03:13:40.000",
            "NewProcessName": "C:\\Users\\pgustavo\\payload.exe",
        },
        {"Channel": "Security", "EventID": 4624},  # no host or time: skipped
    ]


def lines(rows: list[dict[str, object]]) -> bytes:
    return "".join(json.dumps(r) + "\n" for r in rows).encode()


# --- importers ----------------------------------------------------------------------------


def test_short_host() -> None:
    assert short_host("workstation5.theshire.local") == "WORKSTATION5"
    assert short_host("") == "UNKNOWN"


def test_otrf_record_maps_tables_and_drops_metadata() -> None:
    sysmon, security, broken = (otrf_record(r) for r in otrf_rows())
    assert sysmon is not None
    assert security is not None
    assert broken is None
    assert sysmon.table == "Event"
    assert sysmon.event_id == 12
    assert sysmon.host_id == "WORKSTATION5"
    assert sysmon.time == datetime(2020, 10, 20, 3, 13, 44, 211000, tzinfo=UTC)
    assert "Message" not in sysmon.fields
    assert sysmon.fields["Computer"] == "WORKSTATION5.theshire.local"
    assert security.table == "SecurityEvent"


@pytest.mark.parametrize("kind", ["json", "zip", "tar.gz", "utf16"])
def test_read_otrf_containers(tmp_path: Path, kind: str) -> None:
    data = lines(otrf_rows())
    if kind == "json":
        path = tmp_path / "rec.json"
        path.write_bytes(data + b"not json\n[1, 2]\n")
    elif kind == "utf16":
        path = tmp_path / "rec.json"
        path.write_bytes(data.decode().encode("utf-16"))
    elif kind == "zip":
        path = tmp_path / "rec.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("rec.json", data)
            archive.writestr("README.txt", b"ignored")
    else:
        path = tmp_path / "rec.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            info = tarfile.TarInfo("rec.json")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    events = read_otrf(path)
    assert [e.event_id for e in events] == [4688, 12]  # oldest first


EVTX_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID>
<TimeCreated SystemTime="2019-03-19 23:34:25.123456"/><Channel>Security</Channel>
<Computer>PC01.example.corp</Computer></System>
<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
<SubjectUserName>admin</SubjectUserName></LogFileCleared></UserData></Event>"""


def test_evtx_record_reads_system_and_userdata() -> None:
    event = evtx_record(EVTX_XML)
    assert event is not None
    assert (event.table, event.event_id, event.host_id) == ("SecurityEvent", 1102, "PC01")
    assert event.provider == "Microsoft-Windows-Eventlog"
    assert event.fields["SubjectUserName"] == "admin"


def test_evtx_record_eventdata_names_and_params() -> None:
    xml = EVTX_XML.replace(
        "<UserData>",
        "<EventData><Data Name='Image'>a.exe</Data><Data>x</Data></EventData><UserData>",
    )
    event = evtx_record(xml)
    assert event is not None
    assert event.fields["Image"] == "a.exe"
    assert event.fields["param2"] == "x"
    assert evtx_record(EVTX_XML.replace("<Channel>Security</Channel>", "")) is None


def test_read_recording_rejects_unknown_format(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown recording format"):
        read_recording(tmp_path / "x", "pcap")


# --- source and fixture -------------------------------------------------------------------


def test_recorded_source_is_events_only(tmp_path: Path) -> None:
    path = tmp_path / "rec.json"
    path.write_bytes(lines(otrf_rows()))
    source = RecordedSource("t", read_otrf(path))
    start, end = source.time_range()
    assert start == datetime(2020, 10, 20, 3, 0, tzinfo=UTC)
    assert not source.simulated
    assert source.name == "recorded:t"
    assert source.readings(start, end) == []
    assert len(source.events(start, end, tables=["Event"])) == 1
    assert len(source.events(start, end, event_ids=[4688])) == 1
    assert [h.host_id for h in source.hosts()] == ["WORKSTATION5"]
    with pytest.raises(ValueError, match="no usable events"):
        RecordedSource("empty", []).time_range()


def test_write_fixture_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "rec.json"
    path.write_bytes(lines(otrf_rows()))
    out = write_fixture(read_otrf(path), tmp_path / "fx", name="fx", description="d")
    source = FixtureSource(out)
    start, end = source.time_range()
    assert len(source.events(start, end)) == 2
    assert not source.simulated
    with pytest.raises(FileExistsError):
        write_fixture(read_otrf(path), out, name="fx", description="d")


# --- catalog ------------------------------------------------------------------------------


def make_settings(tmp_path: Path, recordings: list[dict[str, object]]) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump({"recordings": recordings}), encoding="utf-8")
    config = RecordedConfig(catalog=path, cache_dir=tmp_path / "cache", timeout_s=5)
    return load_settings().model_copy(update={"recorded": config})


def entry(data: bytes, **overrides: object) -> dict[str, object]:
    url = f"https://raw.githubusercontent.com/o/r/{COMMIT}/rec.json"
    base: dict[str, object] = {
        "id": "minint",
        "title": "MiniNt",
        "source": "test",
        "url": url,
        "sha256": hashlib.sha256(data).hexdigest(),
        "licence": "MIT",
        "format": "otrf",
        "expect": ["DD-025"],
    }
    return {**base, **overrides}


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"url": "https://example.com/o/r/abc/rec.json"}, "downloads only from"),
        ({"url": "https://raw.githubusercontent.com/o/r/main/rec.json"}, "not a branch"),
    ],
)
def test_catalog_refuses_unpinned_urls(
    tmp_path: Path, override: dict[str, object], message: str
) -> None:
    settings = make_settings(tmp_path, [entry(b"x", **override)])
    with pytest.raises(ValueError, match=message):
        rc.load_catalog(settings)


def test_catalog_refuses_duplicate_ids(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, [entry(b"x"), entry(b"x")])
    with pytest.raises(ValueError, match="unique"):
        rc.load_catalog(settings)


def test_fetch_checks_sha_and_reuses_cache(tmp_path: Path) -> None:
    data = lines(otrf_rows())
    settings = make_settings(tmp_path, [entry(data)])
    (rec,) = rc.load_catalog(settings).recordings
    calls: list[str] = []

    def download(url: str, timeout: int) -> bytes:
        calls.append(url)
        return data

    path, downloaded = rc.fetch(settings, rec, download)
    assert downloaded
    assert path.read_bytes() == data
    assert rc.fetch(settings, rec, download) == (path, False)
    assert len(calls) == 1
    with pytest.raises(ValueError, match="does not match the pinned"):
        rc.fetch(settings, rec.model_copy(update={"sha256": "0" * 64}), download)


def test_http_get_is_https_only() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        rc.http_get("http://raw.githubusercontent.com/x", 1)


def test_build_render_and_offline_check(tmp_path: Path) -> None:
    data = lines(otrf_rows())
    settings = make_settings(
        tmp_path, [entry(data, expect=["DD-025", "DD-009"], notes="synthetic")]
    )
    card = rc.build(settings, lambda url, timeout: data)
    (row,) = card.rows
    assert row.fired == ["DD-025"]
    assert row.missed == ["DD-009"]
    assert row.extra == []
    assert row.hosts == ["WORKSTATION5"]
    assert row.events == 2
    assert card.detections_proven == ["DD-025"]

    docs = tmp_path / "docs"
    total = len(load_detections(project_root() / "detections"))
    rc.write(card, docs, total)
    assert rc.stale(card, docs, total) == []
    assert "**synthetic**" not in (docs / "scorecard-recorded.md").read_text(encoding="utf-8")
    assert "- **minint**: synthetic" in (docs / "scorecard-recorded.md").read_text(encoding="utf-8")
    committed = rc.committed(docs)
    assert committed == card
    catalog = rc.load_catalog(settings)
    assert rc.check_committed(card, catalog, docs, settings) == []
    (docs / "img" / "kingpin-badge-recorded.svg").write_text("x", encoding="utf-8")
    assert rc.check_committed(card, catalog, docs, settings) == [
        "kingpin-badge-recorded.svg does not match the committed JSON"
    ]
    other = make_settings(tmp_path / "o", [entry(data, id="other")])
    problems = rc.check_committed(card, rc.load_catalog(other), docs, other)
    assert any("do not match the catalog" in p for p in problems)


def test_repo_catalog_is_valid_and_committed_scorecard_matches() -> None:
    settings = load_settings()
    catalog = rc.load_catalog(settings)
    assert len(catalog.recordings) >= 5
    card = rc.committed(project_root() / "docs")
    assert card is not None
    assert card.proven >= 5, "Phase 7 gate: five detections fire on public recordings"
    assert rc.check_committed(card, catalog, project_root() / "docs", settings) == []


# --- CLI ----------------------------------------------------------------------------------


def test_cli_import_hunts_and_writes_fixture(tmp_path: Path) -> None:
    path = tmp_path / "rec.json"
    path.write_bytes(lines(otrf_rows()))
    result = runner.invoke(app, ["import", "otrf", str(path), "--json"])
    assert result.exit_code == 0, result.output
    assert '"DD-025"' in result.output
    out = tmp_path / "fx"
    result = runner.invoke(app, ["import", "otrf", str(path), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert (out / "events.jsonl").is_file()
    assert runner.invoke(app, ["import", "pcap", str(path)]).exit_code == 2


def test_cli_recorded_check_passes_on_repo() -> None:
    result = runner.invoke(app, ["recorded", "check"])
    assert result.exit_code == 0, result.output
