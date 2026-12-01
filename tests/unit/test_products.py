from __future__ import annotations

from pathlib import Path

import pytest

from daredevil.config import Settings
from daredevil.products import Catalog, is_sinkhole, load_catalog

CATALOG = load_catalog()


def test_catalog_loads_and_has_defender() -> None:
    ids = {p.id for p in CATALOG.products}
    assert {"mde", "mdav", "sysmon"} <= ids
    assert len(CATALOG.binaries()) >= 50  # EDRSilencer's list plus Sysmon


@pytest.mark.parametrize(
    ("text", "hit"),
    [
        (r"Application ID: \device\harddiskvolume3\program files\x\mssense.exe", "mssense.exe"),
        ("MsMpEng.exe", "msmpeng.exe"),
        (r"C:\Program Files\SentinelOne\SentinelAgent.exe", "sentinelagent.exe"),
        (r"Application ID: \device\harddiskvolume3\windows\system32\svchost.exe", None),
        ("not-mssense.exe.bak", None),
    ],
)
def test_binary_in(text: str, hit: str | None) -> None:
    assert CATALOG.binary_in(text) == hit


def test_services_and_drivers() -> None:
    assert CATALOG.service("windefend") == "Microsoft Defender Antivirus"
    assert CATALOG.service("Sysmon64") == "Sysinternals Sysmon"
    assert CATALOG.service("SysmonDrv") == "Sysinternals Sysmon"
    assert CATALOG.service("EventLog") == "Windows telemetry"
    assert CATALOG.service("Microsoft Defender Antivirus Service") == "Microsoft Defender Antivirus"
    assert CATALOG.service("Windows Event Log") == "Windows telemetry"
    assert CATALOG.service("BITS") is None


@pytest.mark.parametrize(
    ("name", "edr"),
    [
        ("weu.endpoint.security.microsoft.com", True),
        ("endpoint.security.microsoft.com", True),
        ("WINATP-GW-CUS.microsoft.com.", True),
        ("wdcp.microsoft.com", True),
        ("x.cp.wd.microsoft.com", True),
        ("us-v20.events.data.microsoft.com", True),
        ("events.data.microsoft.com", False),  # shared Windows telemetry: excluded on purpose
        ("notendpoint.security.microsoft.com.evil", False),
        ("www.microsoft.com", False),
    ],
)
def test_edr_domains(name: str, edr: bool) -> None:
    assert CATALOG.is_edr_domain(name) is edr


def test_wsc_names() -> None:
    assert CATALOG.is_defender("Windows Defender")
    assert CATALOG.is_wsc_known("bitdefender antivirus")
    assert not CATALOG.is_wsc_known("Daredevil Test AV")
    assert not CATALOG.is_defender("Bitdefender Antivirus")


def test_sinkholes() -> None:
    for address in ("0.0.0.0", " 127.0.0.1 ", "::1"):
        assert is_sinkhole(address)
    assert not is_sinkhole("20.50.60.10")


def test_catalog_path_is_configurable(tmp_path: Path) -> None:
    custom = tmp_path / "products.yaml"
    custom.write_text(
        "products:\n  - {id: x, name: X EDR, vendor: X, binaries: [xedr.exe]}\n", encoding="utf-8"
    )
    catalog = load_catalog(Settings(paths={"products": custom}))
    assert isinstance(catalog, Catalog)
    assert catalog.binary_in("XEDR.EXE") == "xedr.exe"
    assert not catalog.is_edr_domain("wdcp.microsoft.com")
