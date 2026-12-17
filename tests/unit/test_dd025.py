"""DD-025 edge cases the scenario fixtures do not reach."""

from __future__ import annotations

from typing import Any

import pytest

from daredevil.config import Settings
from daredevil.models import TelemetryEvent
from daredevil.products import load_catalog
from tests.unit.test_blindings import SYSMON, ev, module, sysmon_proc

DD025 = module("DD-025")
SERVICES = r"HKLM\System\CurrentControlSet\Services"


def reg(
    target: str, details: str = "", image: str = r"C:\Temp\p.exe", eid: int = 13
) -> TelemetryEvent:
    kind = "SetValue" if eid == 13 else "CreateKey"
    return ev(
        "Event", eid, SYSMON, EventType=kind, TargetObject=target, Details=details, Image=image
    )


def mde_reg(action: str, key: str, name: str = "", data: str = "", **extra: Any) -> TelemetryEvent:
    return ev(
        "DeviceRegistryEvents",
        ActionType=action,
        RegistryKey=key,
        RegistryValueName=name,
        RegistryValueData=data,
        InitiatingProcessFileName="reg.exe",
        **extra,
    )


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        (reg(r"HKLM\System\CurrentControlSet\Control\MiniNt", eid=12), "minint"),
        (mde_reg("RegistryKeyCreated", r"HKLM\SYSTEM\ControlSet001\Control\MiniNt"), "minint"),
        (reg(rf"{SERVICES}\EventLog\Start", "DWORD (0x00000004)"), "service"),
        (mde_reg("RegistryValueSet", rf"{SERVICES}\EventLog", "Start", "4"), "service"),
        # services.exe writes are System 7040, DD-008's job.
        (
            reg(
                rf"{SERVICES}\EventLog\Start",
                "DWORD (0x00000004)",
                r"C:\Windows\System32\services.exe",
            ),
            None,
        ),
        (reg(rf"{SERVICES}\EventLog\Start", "DWORD (0x00000003)"), None),
        # Not a logging or security service.
        (reg(rf"{SERVICES}\Spooler\Start", "DWORD (0x00000004)"), None),
        (reg(rf"{SERVICES}\EventLog\Security\File", r"C:\Temp\x.evtx"), "redirect"),
        (
            reg(
                rf"{SERVICES}\EventLog\Security\File",
                r"%SystemRoot%\System32\Winevt\Logs\Security.evtx",
            ),
            None,
        ),
        (
            reg(
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled",
                "DWORD (0x00000000)",
            ),
            "cmdline",
        ),
        (
            reg(
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled",
                "DWORD (0x00000001)",
            ),
            None,
        ),
        (
            sysmon_proc(
                r"C:\Windows\System32\reg.exe",
                r"reg add HKLM\SYSTEM\CurrentControlSet\Control\MiniNt",
            ),
            "minint",
        ),
        (
            sysmon_proc(
                r"C:\Windows\System32\wevtutil.exe", r"wevtutil sl Security /lfn:C:\Temp\s.evtx"
            ),
            "redirect",
        ),
        (
            sysmon_proc(
                r"C:\Windows\System32\wevtutil.exe",
                r"wevtutil set-log Security /lfn:C:\Temp\s.evtx",
            ),
            "redirect",
        ),
        (
            sysmon_proc(
                r"C:\Windows\System32\reg.exe",
                r"reg query HKLM\SYSTEM\CurrentControlSet\Control\MiniNt",
            ),
            None,
        ),
    ],
)
def test_signal(event: TelemetryEvent, expected: str | None) -> None:
    assert DD025.signal(event, load_catalog(Settings())) == expected


@pytest.mark.parametrize(("text", "value"), [("DWORD (0x00000004)", 4), ("0", 0), ("", None)])
def test_dword(text: str, value: int | None) -> None:
    assert DD025.dword(text) == value
