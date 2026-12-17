"""Unit tests for the v3 blinding detections' building blocks (DD-016..DD-024).

Scenario tests in test_detections.py cover each detection end to end on fixtures; these pin
the edge cases the fixtures do not reach.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from types import ModuleType
from typing import Any

import pytest

from daredevil.config import Settings, detections_dir
from daredevil.detections.context import DetectionContext
from daredevil.detections.registry import load_detections
from daredevil.models import TelemetryEvent
from daredevil.senses.process import as_image_load, as_process_start, basename

T0 = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
UPDATES = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates"


def module(detection_id: str) -> ModuleType:
    folder = next(detections_dir(Settings()).glob(f"{detection_id}-*"))
    spec = importlib.util.spec_from_file_location(f"test_{detection_id}", folder / "reference.py")
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ev(
    table: str, event_id: int | None = None, channel: str | None = None, **fields: Any
) -> TelemetryEvent:
    return TelemetryEvent(
        time=T0,
        host_id="WIN11-LAB-02",
        table=table,
        event_id=event_id,
        channel=channel,
        fields=fields,
    )


def sysmon_proc(
    image: str, cmd: str, parent: str = r"C:\Windows\System32\cmd.exe"
) -> TelemetryEvent:
    return ev("Event", 1, SYSMON, Image=image, CommandLine=cmd, ParentImage=parent)


# --- shared process helper ---------------------------------------------------------------


def test_process_start_from_every_table() -> None:
    mde = ev(
        "DeviceProcessEvents",
        ActionType="ProcessCreated",
        FileName="bcdedit.exe",
        FolderPath=r"C:\Windows\System32\bcdedit.exe",
        ProcessCommandLine="bcdedit /enum",
        InitiatingProcessFileName="cmd.exe",
    )
    sec = ev(
        "SecurityEvent",
        4688,
        NewProcessName=r"C:\Windows\System32\reg.exe",
        CommandLine="reg query x",
        ParentProcessName=r"C:\Windows\System32\cmd.exe",
    )
    sm = sysmon_proc(r"C:\Windows\System32\WerFaultSecure.exe", "x /pid 1")
    starts = [as_process_start(e) for e in (mde, sec, sm)]
    assert [s.name if s else None for s in starts] == [
        "bcdedit.exe",
        "reg.exe",
        "werfaultsecure.exe",
    ]
    assert all(s is not None and s.parent_name == "cmd.exe" for s in starts)
    assert as_process_start(ev("DeviceProcessEvents", ActionType="ProcessTerminated")) is None
    assert as_process_start(ev("Event", 13, SYSMON)) is None


def test_image_load_and_basename() -> None:
    load = as_image_load(
        ev(
            "Event",
            7,
            SYSMON,
            Image=r"C:\Tools\x.exe",
            ImageLoaded=r"C:\Windows\System32\BindFltApi.dll",
        )
    )
    assert load is not None
    assert load.module == "bindfltapi.dll"
    assert load.process_name == "x.exe"
    assert basename('"C:/Program Files/A/B.EXE"') == "b.exe"


# --- per-detection edge cases --------------------------------------------------------------


def test_dd016_only_outside_error_reporting() -> None:
    dd016 = module("DD-016")
    parents = {"wermgr.exe", "svchost.exe", "werfault.exe", "werfaultsecure.exe"}
    image = r"C:\Windows\System32\WerFaultSecure.exe"
    tool = as_process_start(sysmon_proc(image, "/pid 3120 /encfile 12", r"C:\Users\Public\ef.exe"))
    wer = as_process_start(
        sysmon_proc(image, "/pid 3120 /encfile 12", r"C:\Windows\System32\wermgr.exe")
    )
    no_args = as_process_start(sysmon_proc(image, "/pid 3120", r"C:\Users\Public\ef.exe"))
    assert tool
    assert dd016.is_freeze(tool, parents)
    assert wer
    assert not dd016.is_freeze(wer, parents)
    assert no_args
    assert not dd016.is_freeze(no_args, parents)


def test_dd020_parses_exclusions_and_grades_them() -> None:
    dd020 = module("DD-020")
    cmd = sysmon_proc("powershell.exe", 'Add-MpPreference -ExclusionPath "C:\\Program Files\\App"')
    assert dd020.exclusion(cmd) == ("path", r"C:\Program Files\App")
    ext = sysmon_proc("powershell.exe", "Set-MpPreference -ExclusionExtension .ps1")
    assert dd020.exclusion(ext) == ("extension", ".ps1")
    removed = ev("Event", 5007, DEFENDER, **{"New Value": ""})
    assert dd020.exclusion(removed) is None
    assert dd020.is_broad("paths", "C:\\")
    assert dd020.is_broad("path", r"C:\Users\Public")
    assert dd020.is_broad("extension", ".ps1")
    assert not dd020.is_broad("extension", "mdf")
    assert not dd020.is_broad("path", r"D:\SQLData")
    assert dd020.allowed(r"d:\sqldata\db1", [r"d:\sqldata"])
    assert dd020.allowed(".mdf", [".mdf"])
    assert not dd020.allowed(".exe", [".mdf"])


def test_dd021_reads_not_writes() -> None:
    dd021 = module("DD-021")
    check = as_process_start(
        sysmon_proc("MpCmdRun.exe", "MpCmdRun.exe -CheckExclusion -path C:\\x")
    )
    status = as_process_start(sysmon_proc("powershell.exe", "Get-MpComputerStatus"))
    assert check
    assert dd021.recon(check) == ("MpCmdRun -CheckExclusion", 0.85)
    assert status
    assert dd021.recon(status) is None


def test_dd022_removal_tools_only_from_their_folders() -> None:
    dd022 = module("DD-022")
    target = r"C:\Windows\System32\drivers\BTR.sys:changelist"
    real = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"
    fake = r"C:\Users\Public\MsMpEng.exe"
    assert dd022.btr_signal(ev("Event", 15, SYSMON, Image=real, TargetFilename=target)) is None
    assert dd022.btr_signal(ev("Event", 15, SYSMON, Image=fake, TargetFilename=target)) == "stream"
    by_system = ev("Event", 15, SYSMON, Image="System", TargetFilename=target, ProcessId=4)
    assert dd022.btr_signal(by_system) is None
    args = ev(
        "DeviceRegistryEvents",
        RegistryKey=r"HKLM\SYSTEM\ControlSet001\Services\BTR",
        RegistryValueName="Args",
        RegistryValueData=target,
    )
    assert dd022.btr_signal(args) == "args"


def test_dd023_revert_is_not_an_attack() -> None:
    dd023 = module("DD-023")
    assert (
        dd023.safe_mode(sysmon_proc("bcdedit.exe", "bcdedit /set {current} safeboot minimal"))
        == "bcdedit"
    )
    assert (
        dd023.safe_mode(sysmon_proc("bcdedit.exe", "bcdedit /deletevalue {current} safeboot"))
        is None
    )
    installer = ev(
        "Event",
        12,
        SYSMON,
        EventType="CreateKey",
        Image=r"C:\Windows\servicing\TrustedInstaller.exe",
        TargetObject=r"HKLM\System\CurrentControlSet\Control\SafeBoot\Minimal\WinDefend",
    )
    assert dd023.safe_mode(installer) is None


@pytest.mark.parametrize(
    ("value", "hit"),
    [
        (
            UPDATES + r"\SignatureDisableUpdateOnStartupWithoutEngine = 0x1",
            True,
        ),
        (
            UPDATES + r"\SignatureDisableUpdateOnStartupWithoutEngine = 0x0",
            False,
        ),
        (
            UPDATES + r"\SignatureUpdateInterval = 0x4",
            False,
        ),
    ],
)
def test_dd024_only_disabling_settings(value: str, hit: bool) -> None:
    dd024 = module("DD-024")
    event = ev("Event", 5007, DEFENDER, **{"New Value": value})
    assert (dd024.freeze(event) == "settings") is hit


# --- DD-018 end to end with a small in-memory source --------------------------------------


class ListSource:
    def __init__(self, events: list[TelemetryEvent]) -> None:
        self._events = sorted(events, key=lambda e: e.time)

    def events(
        self,
        start: datetime,
        end: datetime,
        *,
        host_id: str | None = None,
        tables: Iterable[str] | None = None,
        event_ids: Iterable[int] | None = None,
    ) -> list[TelemetryEvent]:
        wanted = set(tables) if tables is not None else None
        return [
            e for e in self._events
            if start <= e.time < end and (wanted is None or e.table in wanted)
        ]  # fmt: skip


def at(minutes: float, event: TelemetryEvent) -> TelemetryEvent:
    return event.model_copy(update={"time": T0 + timedelta(minutes=minutes)})


def sense_state(state: str) -> TelemetryEvent:
    return ev("Event", 7036, "System", param1="Sense", param2=state, ServiceName="Sense")


def run_dd018(events: list[TelemetryEvent], end_minutes: float = 120) -> list[Any]:
    settings = Settings()
    detection = next(d for d in load_detections(detections_dir(settings)) if d.id == "DD-018")
    ctx = DetectionContext(
        detection=detection,
        source=ListSource(events),  # type: ignore[arg-type]
        settings=settings,
        start=T0 - timedelta(hours=1),
        end=T0 + timedelta(minutes=end_minutes),
    )
    return module("DD-018").detect(ctx)  # type: ignore[no-any-return]


MSI = r"C:\Windows\System32\msiexec.exe"


def test_dd018_needs_installer_and_missing_return() -> None:
    install = at(0, sysmon_proc(MSI, "msiexec /i agent.msi"))
    stop = at(1, sense_state("stopped"))
    kill = at(1.1, sysmon_proc(r"C:\Windows\System32\taskkill.exe", "taskkill /F /IM msiexec.exe"))
    findings = run_dd018([install, stop, kill])
    assert len(findings) == 1
    assert findings[0].confidence == pytest.approx(0.9)
    assert len(run_dd018([install, stop])) == 1  # no kill seen: still a finding, lower confidence
    assert run_dd018([stop]) == []  # no installer: DD-008's job, not this one
    assert run_dd018([install, stop, at(10, sense_state("running"))]) == []  # it came back
    assert run_dd018([install, stop], end_minutes=10) == []  # too early to tell
