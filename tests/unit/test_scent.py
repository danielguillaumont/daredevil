"""Scent driver intelligence (BUILD_PLAN §6.3) and DD-007."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from daredevil.cli import app
from daredevil.config import Settings, detections_dir, fixtures_dir, project_root
from daredevil.detections.registry import load_detections
from daredevil.detections.runner import hunt_window, run_detections
from daredevil.models import TelemetryEvent
from daredevil.senses import scent
from daredevil.sources import FixtureSource

A = "a" * 64
B = "b" * 64
AUTH = "C" * 64
FAKE_TEST = hashlib.sha256(b"DAREDEVIL-FAKE-TEST-DRIVER-NOT-A-REAL-HASH").hexdigest()

POLICY = f"""<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>10.0.1.0</VersionEx>
  <FileRules>
    <Allow ID="ID_ALLOW_ALL_1" FriendlyName="" FileName="*" />
    <Deny ID="ID_DENY_X_SHA1" FriendlyName="x\\\\abc Hash Sha1" Hash="{"1" * 40}" />
    <Deny ID="ID_DENY_X_SHA256" FriendlyName="x\\\\abc Hash Sha256" Hash="{AUTH}" />
    <Deny ID="ID_DENY_X_PAGE" FriendlyName="x\\\\abc Hash Page Sha256" Hash="{"D" * 64}" />
    <Deny ID="ID_DENY_AMP" FriendlyName="amp FileRule" FileName="amp.sys"
          MinimumFileVersion="0.0.0.0" MaximumFileVersion="5.4.11.1" />
  </FileRules>
</SiPolicy>
"""

LOLDRIVERS = [
    {
        "Id": "id-1",
        "Category": "vulnerable driver",
        "Verified": "TRUE",
        "Tags": ["vuln.sys", "VULN.sys"],
        "KnownVulnerableSamples": [
            {
                "SHA256": A.upper(),
                "Authentihash": {"SHA256": AUTH.lower()},
                "ResearchEvidence": {"Filename": "Vuln.sys"},
            },
            {"SHA256": "", "Authentihash": None},
        ],
    },
    {
        "Id": "id-2",
        "Category": "malicious",
        "Verified": "FALSE",
        "Tags": [],
        "KnownVulnerableSamples": [{"SHA256": B, "Authentihash": None}],
    },
    {"Id": "id-3", "Category": "something else", "KnownVulnerableSamples": [{"SHA256": A}]},
]


def policy_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(scent.MS_POLICY_MEMBER, POLICY)
    return buf.getvalue()


def test_ms_blocklist_keeps_flat_sha256_authenticode_and_name_rules() -> None:
    ms = scent.ms_blocklist_from_zip(policy_zip())
    assert ms.version == "10.0.1.0"
    assert ms.authentihashes == frozenset({AUTH})
    assert [r["file_name"] for r in ms.filename_rules] == ["amp.sys"]
    assert ms.filename_rules[0]["max_version"] == "5.4.11.1"


def test_loldrivers_trim_and_microsoft_tagging() -> None:
    ms = scent.parse_ms_blocklist(POLICY)
    vuln, bad = scent.loldrivers_entries(LOLDRIVERS, ms)
    assert vuln.sha256 == A
    assert vuln.name == "vuln.sys"
    assert vuln.names == ()  # one distinct name after normalising
    assert vuln.ms_blocklist
    assert vuln.authentihash_sha256 == AUTH
    assert bad.category == "malicious"
    assert not bad.verified
    assert not bad.ms_blocklist
    assert bad.name == "unknown.sys"
    assert not scent.loldrivers_entries(LOLDRIVERS)[0].ms_blocklist


def test_snapshot_round_trip(tmp_path: Path) -> None:
    ms = scent.parse_ms_blocklist(POLICY)
    header, entries = scent.build_snapshot(LOLDRIVERS, ms, datetime(2026, 12, 1, tzinfo=UTC))
    assert header["sources"]["ms_blocklist"]["matched_to_loldrivers"] == 1
    path = tmp_path / "s" / "drivers.jsonl"
    scent.write_snapshot(path, header, entries)
    again_header, again = scent.read_snapshot(path)
    assert again_header == json.loads(json.dumps(header))
    assert again == entries
    intel = scent.load_intel([path, tmp_path / "missing.jsonl"])
    assert len(intel) == 2
    assert intel.lookup(A.upper()) == entries[0]
    assert intel.lookup(None) is None
    assert intel.sources == ("drivers.jsonl",)


def test_committed_snapshot_and_test_blocklist() -> None:
    root = project_root()
    header, entries = scent.read_snapshot(root / "tests/fixtures/scent/drivers.jsonl")
    assert header["note"].startswith("Hashes and names only")
    assert len(entries) > 2000
    assert {e.category for e in entries} == {"vulnerable driver", "malicious"}
    assert sum(e.ms_blocklist for e in entries) > 100
    assert all(scent.SHA256_RE.match(e.sha256) for e in entries)
    assert FAKE_TEST not in {e.sha256 for e in entries}
    test_header, [test_entry] = scent.read_snapshot(
        root / "lab/emulations/KP-KILL-DRIVER/test-blocklist.jsonl"
    )
    assert "FAKE" in test_header["note"]
    assert test_entry.sha256 == FAKE_TEST
    assert test_entry.category == "test"


def test_driver_loads_from_sysmon_and_mde() -> None:
    t = datetime(2026, 11, 9, 11, tzinfo=UTC)
    events = [
        TelemetryEvent(
            time=t,
            host_id="H",
            table="Event",
            event_id=6,
            channel="Microsoft-Windows-Sysmon/Operational",
            fields={"ImageLoaded": r"C:\x\Vuln.SYS", "Hashes": f"SHA1=ab,SHA256={A.upper()}"},
        ),
        TelemetryEvent(
            time=t - timedelta(seconds=5),
            host_id="H",
            table="DeviceEvents",
            fields={"ActionType": "DriverLoad", "FolderPath": "C:/y/z.sys", "SHA256": "nope"},
        ),
        TelemetryEvent(time=t, host_id="H", table="DeviceEvents", fields={"ActionType": "X"}),
        TelemetryEvent(time=t, host_id="H", table="Event", event_id=6, channel="System"),
    ]
    mde, sysmon = scent.driver_loads(events)
    assert (sysmon.sha256, sysmon.name, sysmon.table) == (A, "vuln.sys", "Sysmon 6")
    assert (mde.sha256, mde.name) == (None, "z.sys")
    assert scent.sysmon_sha256("MD5=1,IMPHASH=2") is None


def test_fetch_only_allows_the_two_sources() -> None:
    with pytest.raises(ValueError, match="refusing"):
        scent.fetch("https://example.com/driver.sys")


def test_scent_cli_update_and_watchlist(tmp_path: Path) -> None:
    lol = tmp_path / "drivers.json"
    lol.write_text(json.dumps(LOLDRIVERS), encoding="utf-8")
    zipped = tmp_path / "VulnerableDriverBlockList.zip"
    zipped.write_bytes(policy_zip())
    out = tmp_path / "snap.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["scent", "update", "--loldrivers", str(lol), "--ms-blocklist", str(zipped), "--out",
         str(out)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "2 driver hashes" in result.output
    assert len(scent.read_snapshot(out)[1]) == 2

    csv_path = tmp_path / "wl" / "driver-intel.csv"
    result = runner.invoke(app, ["scent", "watchlist", str(csv_path)])
    assert result.exit_code == 0, result.output
    lines = csv_path.read_text(encoding="utf-8").splitlines()
    assert lines[0] == ",".join(scent.WATCHLIST_COLUMNS)
    assert any(line.startswith(FAKE_TEST) and ",test," in line for line in lines)
    assert any("microsoft-driver-blocklist" in line for line in lines)


def test_dd007_merges_sysmon_and_mde_reports_of_one_load() -> None:
    settings = Settings()
    dd007 = [d for d in load_detections(detections_dir(settings)) if d.id == "DD-007"]
    source = FixtureSource(fixtures_dir(settings) / "byovd")
    start, end = hunt_window(source, timedelta(hours=24))
    [hit] = run_detections(source, settings, dd007, start, end, raise_errors=True).findings
    loads = [e for e in hit.evidence if e["type"] == "driver_load"]
    assert [e["table"] for e in loads] == ["Sysmon 6", "DeviceEvents DriverLoad"]
    [intel] = [e for e in hit.evidence if e["type"] == "driver_intel"]
    assert intel["category"] == "test"
    assert hit.severity == "high"
