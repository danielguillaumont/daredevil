"""Synthetic multi-sense telemetry for Daredevil's offline mode.

Generates ``tests/fixtures/baseline`` (3 lab hosts x 7 days, 15-minute windows) and a set of
scenario overlays on top of it. Output is deterministic: the same code always writes the same
bytes, and ``tests/unit/test_fixtures.py`` fails if a committed fixture drifts from this file.

    uv run python tests/fixtures/gen.py            # regenerate everything
    uv run python tests/fixtures/gen.py --check    # verify committed fixtures are current

Every number here is synthetic. Event IDs, channels and column names follow Microsoft's
documentation; anything not yet confirmed in the lab is listed in the README "To verify".

Host personalities
------------------
* ``WIN11-LAB-01``: a laptop. Sleeps overnight and most of the weekend, sometimes closes the lid
  at lunch, works off VPN on Thursday afternoon and Friday evening (corporate network and DNS
  sensors can't see it then), patch reboot on Wednesday.
* ``WIN11-LAB-02``: an always-on developer desktop with heavy PowerShell use and a quiet but
  never-silent night. Reboots for updates early on Sunday.
* ``SRV22-LAB-DC``: a domain controller, busy around the clock with a daytime bump.

The incident day is the last day (Monday 2026-11-09), so ``hunt --since 24h`` covers it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import shutil
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from daredevil.products import load_catalog

HERE = Path(__file__).resolve().parent

START = datetime(2026, 11, 3, tzinfo=UTC)  # Tuesday
DAYS = 7
END = START + timedelta(days=DAYS)  # Tuesday 2026-11-10 00:00
DAY = END - timedelta(days=1)  # Monday 2026-11-09: the incident day
WINDOW = timedelta(minutes=15)
SEED = 20261109

CH_SECURITY = "Security"
CH_SYSTEM = "System"
CH_APPLICATION = "Application"
CH_DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CH_POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
CH_SYSMON = "Microsoft-Windows-Sysmon/Operational"
CHANNELS = (CH_SECURITY, CH_SYSTEM, CH_APPLICATION, CH_DEFENDER, CH_POWERSHELL, CH_SYSMON)
SENSE_STREAMS = ("edr", "network", "dns", "identity")
STREAMS = SENSE_STREAMS + CHANNELS

# Tables a dead or blocked EDR sensor stops sending.
EDR_TABLES = [
    "DeviceInfo",
    "DeviceEvents",
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "DeviceRegistryEvents",
    "DeviceFileEvents",
]
# Tables only visible while the host is on the corporate network.
CORP_NET_TABLES = ["DnsEvents", "CommonSecurityLog"]

DNS_SERVER = "SRV22-LAB-DC"
EDR_DOMAINS = ("weu.endpoint.security.microsoft.com", "wdcp.microsoft.com")

# Clearly fake hash for the benign Kingpin test driver. It is not the hash of any real file.
FAKE_TEST_DRIVER_SHA256 = hashlib.sha256(b"DAREDEVIL-FAKE-TEST-DRIVER-NOT-A-REAL-HASH").hexdigest()

MDE_BINARIES = {
    "MsSense.exe": r"\device\harddiskvolume3\program files\windows defender advanced threat protection\mssense.exe",  # noqa: E501
    "SenseCncProxy.exe": r"\device\harddiskvolume3\program files\windows defender advanced threat protection\sensecncproxy.exe",  # noqa: E501
    "SenseIR.exe": r"\device\harddiskvolume3\program files\windows defender advanced threat protection\senseir.exe",  # noqa: E501
    "MsMpEng.exe": r"\device\harddiskvolume3\programdata\microsoft\windows defender\platform\4.18.25100.9-0\msmpeng.exe",  # noqa: E501
}


# --------------------------------------------------------------------------- helpers


def at(day: datetime, hhmm: str, second: int = 0) -> datetime:
    hours, minutes = (int(x) for x in hhmm.split(":"))
    return day.replace(hour=hours, minute=minutes, second=second)


def floor_window(t: datetime) -> datetime:
    return t - (t - START) % WINDOW


def iso(t: datetime) -> str:
    return t.isoformat()


def poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def overlap(a0: datetime, a1: datetime, b0: datetime, b1: datetime) -> float:
    seconds = (min(a1, b1) - max(a0, b0)).total_seconds()
    return max(0.0, seconds) / (a1 - a0).total_seconds()


def device_id(host_id: str) -> str:
    return hashlib.sha1(f"mde:{host_id}".encode()).hexdigest()


def aad_id(host_id: str) -> str:
    h = hashlib.md5(f"aad:{host_id}".encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


# --------------------------------------------------------------------------- profiles


@dataclass
class Profile:
    host_id: str
    kind: str
    os_platform: str
    ip: str
    peak: dict[str, float]
    idle: dict[str, float]
    asleep: list[tuple[datetime, datetime]] = field(default_factory=list)
    vpn_off: list[tuple[datetime, datetime]] = field(default_factory=list)
    reboots: list[datetime] = field(default_factory=list)

    @property
    def fqdn(self) -> str:
        return f"{self.host_id.lower()}.lab.daredevil.local"

    def host_row(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "fqdn": self.fqdn,
            "device_id": device_id(self.host_id),
            "aad_device_id": aad_id(self.host_id),
            "ips": [self.ip],
            "kind": self.kind,
            "tags": ["daredevil-lab"],
        }

    def awake_fraction(self, w0: datetime) -> float:
        w1 = w0 + WINDOW
        return 1.0 - min(1.0, sum(overlap(w0, w1, a, b) for a, b in self.asleep))

    def awake_at(self, t: datetime) -> bool:
        return not any(a <= t < b for a, b in self.asleep)

    def on_corp_net(self, t: datetime) -> bool:
        return not any(a <= t < b for a, b in self.vpn_off)

    def corp_fraction(self, w0: datetime) -> float:
        w1 = w0 + WINDOW
        return 1.0 - min(1.0, sum(overlap(w0, w1, a, b) for a, b in self.vpn_off))


def workday_activity(t: datetime) -> float:
    h = t.hour + t.minute / 60
    if h < 7:
        return 0.0
    if h < 8.5:
        return 0.7 * (h - 7) / 1.5
    if h < 12:
        return 1.0
    if h < 13:
        return 0.55
    if h < 17.5:
        return 1.0
    if h < 19:
        return 1.0 - 0.7 * (h - 17.5) / 1.5
    if h < 23:
        return 0.25
    return 0.05


def activity(profile: Profile, t: datetime) -> float:
    weekend = t.weekday() >= 5
    if profile.kind == "server":
        return 0.25 + 0.15 * (0.0 if weekend else workday_activity(t))
    if weekend:
        if profile.kind == "workstation" and t.weekday() == 5 and 13 <= t.hour < 16:
            return 0.35
        return 0.08
    return workday_activity(t)


def build_profiles() -> list[Profile]:
    rng = random.Random(SEED)
    laptop = Profile(
        host_id="WIN11-LAB-01",
        kind="laptop",
        os_platform="Windows11",
        ip="10.20.0.21",
        peak={
            "edr": 700,
            "network": 260,
            "dns": 180,
            "identity": 4.0,
            CH_SECURITY: 300,
            CH_SYSTEM: 18,
            CH_APPLICATION: 12,
            CH_DEFENDER: 0.6,
            CH_POWERSHELL: 8,
            CH_SYSMON: 420,
        },
        idle={
            "edr": 140,
            "network": 40,
            "dns": 30,
            "identity": 0.6,
            CH_SECURITY: 60,
            CH_SYSTEM: 6,
            CH_APPLICATION: 3,
            CH_DEFENDER: 0.3,
            CH_POWERSHELL: 1,
            CH_SYSMON: 90,
        },
    )
    desktop = Profile(
        host_id="WIN11-LAB-02",
        kind="workstation",
        os_platform="Windows11",
        ip="10.20.0.22",
        peak={
            "edr": 1100,
            "network": 420,
            "dns": 300,
            "identity": 5.0,
            CH_SECURITY: 460,
            CH_SYSTEM: 22,
            CH_APPLICATION: 16,
            CH_DEFENDER: 0.6,
            CH_POWERSHELL: 85,
            CH_SYSMON: 650,
        },
        idle={
            "edr": 120,
            "network": 55,
            "dns": 40,
            "identity": 0.5,
            CH_SECURITY: 90,
            CH_SYSTEM: 8,
            CH_APPLICATION: 4,
            CH_DEFENDER: 0.3,
            CH_POWERSHELL: 14,
            CH_SYSMON: 95,
        },
    )
    server = Profile(
        host_id="SRV22-LAB-DC",
        kind="server",
        os_platform="WindowsServer2022",
        ip="10.20.0.10",
        peak={
            "edr": 900,
            "network": 900,
            "dns": 300,
            "identity": 160,
            CH_SECURITY: 5200,
            CH_SYSTEM: 60,
            CH_APPLICATION: 20,
            CH_DEFENDER: 0.8,
            CH_POWERSHELL: 60,
            CH_SYSMON: 700,
        },
        idle={
            "edr": 160,
            "network": 120,
            "dns": 40,
            "identity": 20,
            CH_SECURITY: 700,
            CH_SYSTEM: 10,
            CH_APPLICATION: 3,
            CH_DEFENDER: 0.2,
            CH_POWERSHELL: 15,
            CH_SYSMON: 120,
        },
    )

    # Laptop: sleeps outside the working day, sometimes at lunch, most of the weekend.
    awake_spans: list[tuple[datetime, datetime]] = []
    for offset in range(DAYS):
        day = START + timedelta(days=offset)
        weekday = day.weekday()
        if day == DAY:
            awake_spans.append((at(day, "08:05"), at(day, "18:40")))
        elif weekday < 5:
            wake = at(day, "08:00") + timedelta(minutes=rng.randint(-15, 35))
            sleep = at(day, "18:00") + timedelta(minutes=rng.randint(0, 75))
            if weekday in (1, 3):  # Tue, Thu: lid closed over lunch
                lunch = at(day, "12:35") + timedelta(minutes=rng.randint(-5, 10))
                awake_spans += [(wake, lunch), (lunch + timedelta(minutes=40), sleep)]
            else:
                awake_spans.append((wake, sleep))
        elif weekday == 5:
            awake_spans.append((at(day, "10:00"), at(day, "11:30")))
    cursor = START
    for a, b in awake_spans:
        laptop.asleep.append((cursor, a))
        cursor = b
    laptop.asleep.append((cursor, END))
    thursday = START + timedelta(days=2)
    friday = START + timedelta(days=3)
    laptop.vpn_off = [
        (at(thursday, "13:20"), at(thursday, "15:40")),  # working from a cafe
        (at(friday, "16:00"), at(friday, "23:59")),  # left the office early
    ]
    laptop.reboots = [at(START + timedelta(days=1), "10:05")]  # Wednesday patching
    desktop.reboots = [at(START + timedelta(days=5), "03:10")]  # Sunday updates
    server.reboots = [at(START + timedelta(days=5), "04:20")]
    return [laptop, desktop, server]


# --------------------------------------------------------------------------- telemetry


def window_counts(profile: Profile, rng: random.Random, w0: datetime) -> dict[str, int]:
    awake = profile.awake_fraction(w0)
    corp = profile.corp_fraction(w0)
    a = activity(profile, w0 + WINDOW / 2)
    reboot_now = any(w0 <= r < w0 + WINDOW for r in profile.reboots)
    reboot_prev = any(w0 - WINDOW <= r < w0 for r in profile.reboots)
    counts: dict[str, int] = {}
    for stream in STREAMS:
        lam = profile.idle[stream] + (profile.peak[stream] - profile.idle[stream]) * a
        lam *= math.exp(rng.gauss(0, 0.12)) * awake
        if stream in ("network", "dns"):
            lam *= corp
        if reboot_now:
            lam *= 0.6
            if stream == CH_SYSTEM:
                lam += 35  # boot and shutdown events
        if reboot_prev and stream == "edr":
            lam *= 0.3  # sensor reconnecting after boot
        counts[stream] = poisson(rng, lam)
    return counts


def telemetry_row(host_id: str, w0: datetime, counts: dict[str, int]) -> dict[str, Any]:
    eventlog = sum(counts[c] for c in CHANNELS if c != CH_SYSMON)
    return {
        "host_id": host_id,
        "window_start": iso(w0),
        "senses": {
            "edr": counts["edr"],
            "eventlog": eventlog,
            "sysmon": counts[CH_SYSMON],
            "network": counts["network"],
            "dns": counts["dns"],
            "identity": counts["identity"],
        },
        "channels": {c: counts[c] for c in CHANNELS},
    }


def windows(start: datetime = START, end: datetime = END) -> Iterator[datetime]:
    t = start
    while t < end:
        yield t
        t += WINDOW


def baseline_telemetry(profiles: list[Profile]) -> list[dict[str, Any]]:
    rows = []
    for index, profile in enumerate(profiles):
        rng = random.Random(SEED * 31 + index)
        for w0 in windows():
            counts = window_counts(profile, rng, w0)
            if profile.awake_fraction(w0) == 0:
                continue  # asleep: no row at all, silence on every sense
            rows.append(telemetry_row(profile.host_id, w0, counts))
    return rows


# --------------------------------------------------------------------------- events


def ev(
    t: datetime,
    host_id: str,
    table: str,
    event_id: int | None = None,
    channel: str | None = None,
    provider: str | None = None,
    **fields: Any,
) -> dict[str, Any]:
    row: dict[str, Any] = {"time": iso(t), "host_id": host_id, "table": table}
    if event_id is not None:
        row["event_id"] = event_id
    if channel is not None:
        row["channel"] = channel
    if provider is not None:
        row["provider"] = provider
    row["fields"] = fields
    return row


def device_info(profile: Profile, t: datetime, state: str = "Active") -> dict[str, Any]:
    return ev(
        t,
        profile.host_id,
        "DeviceInfo",
        DeviceId=device_id(profile.host_id),
        DeviceName=profile.fqdn,
        OSPlatform=profile.os_platform,
        OnboardingStatus="Onboarded",
        SensorHealthState=state,
        MachineGroup="Daredevil Lab",
        DeviceManualTags=["daredevil-lab"],
    )


def dns_query(profile: Profile, t: datetime, name: str, answer: str) -> dict[str, Any]:
    return ev(
        t,
        profile.host_id,
        "DnsEvents",
        Computer=DNS_SERVER,
        ClientIP=profile.ip,
        Name=name,
        QueryType="A",
        SubType="LookupQuery",
        ResultCode=0,
        IPAddresses=answer,
    )


def defender_event(host_id: str, t: datetime, event_id: int, **fields: Any) -> dict[str, Any]:
    return ev(
        t,
        host_id,
        "Event",
        event_id,
        channel=CH_DEFENDER,
        provider="Microsoft-Windows-Windows Defender",
        **fields,
    )


def system_event(host_id: str, t: datetime, event_id: int, **fields: Any) -> dict[str, Any]:
    return ev(
        t,
        host_id,
        "Event",
        event_id,
        channel=CH_SYSTEM,
        provider="Service Control Manager",
        **fields,
    )


def sysmon_event(host_id: str, t: datetime, event_id: int, **fields: Any) -> dict[str, Any]:
    return ev(
        t,
        host_id,
        "Event",
        event_id,
        channel=CH_SYSMON,
        provider="Microsoft-Windows-Sysmon",
        **fields,
    )


def security_event(host_id: str, t: datetime, event_id: int, **fields: Any) -> dict[str, Any]:
    return ev(
        t,
        host_id,
        "SecurityEvent",
        event_id,
        channel=CH_SECURITY,
        provider="Microsoft-Windows-Security-Auditing",
        **fields,
    )


def driver_load(host_id: str, t: datetime, name: str, sha256: str, signer: str) -> dict[str, Any]:
    return sysmon_event(
        host_id,
        t,
        6,
        ImageLoaded=rf"C:\Windows\System32\drivers\{name}",
        Hashes=f"SHA256={sha256.upper()}",
        Signed="true",
        Signature=signer,
        SignatureStatus="Valid",
    )


def synthetic_hash(label: str) -> str:
    return hashlib.sha256(f"daredevil-synthetic:{label}".encode()).hexdigest()


BOOT_DRIVERS = (
    ("ndis.sys", "Microsoft Windows"),
    ("tcpip.sys", "Microsoft Windows"),
    ("WdFilter.sys", "Microsoft Windows"),
    ("intelppm.sys", "Microsoft Windows"),
)

ROUTINE_SERVICES = (
    ("Windows Update", "wuauserv"),
    ("Background Intelligent Transfer Service", "BITS"),
    ("Windows Modules Installer", "TrustedInstaller"),
)


def baseline_events(profiles: list[Profile]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    rng = random.Random(SEED + 7)
    for profile in profiles:
        hid = profile.host_id
        # DeviceInfo heartbeat roughly hourly while the sensor is up. VERIFY-IN-LAB cadence.
        for hour in windows(START, END):
            if hour.minute != 0:
                continue
            t = hour + timedelta(minutes=rng.randint(0, 9), seconds=rng.randint(0, 59))
            if profile.awake_at(t):
                events.append(device_info(profile, t))
            # The sensor and AV cloud resolve their endpoints through corporate DNS.
            if profile.awake_at(t) and profile.on_corp_net(t):
                for i, domain in enumerate(EDR_DOMAINS):
                    answer = f"20.50.{60 + i}.{10 + rng.randint(0, 40)}"
                    events.append(dns_query(profile, t + timedelta(seconds=7 * i), domain, answer))
            # Signature updates every ~6 h.
            if hour.hour % 6 == 2 and profile.awake_at(t):
                events.append(
                    defender_event(
                        hid,
                        t + timedelta(minutes=3),
                        2000,
                        **{
                            "Current Signature Version": "1.421.118.0",
                            "Previous Signature Version": "1.421.97.0",
                        },
                    )
                )
            # Daily quick scan at 12:15.
            if hour.hour == 12 and profile.awake_at(hour + timedelta(minutes=15)):
                t_scan = hour + timedelta(minutes=15)
                events.append(defender_event(hid, t_scan, 1000, **{"Scan Type": "Quick Scan"}))
                events.append(
                    defender_event(
                        hid, t_scan + timedelta(minutes=6), 1001, **{"Scan Type": "Quick Scan"}
                    )
                )
            # Routine service churn (System 7036) for non-security services.
            if hour.hour in (3, 11, 16) and profile.awake_at(t):
                name, short = ROUTINE_SERVICES[rng.randrange(len(ROUTINE_SERVICES))]
                t_svc = t + timedelta(minutes=12)
                events.append(
                    system_event(hid, t_svc, 7036, param1=name, param2="running", ServiceName=short)
                )
                events.append(
                    system_event(
                        hid,
                        t_svc + timedelta(minutes=4),
                        7036,
                        param1=name,
                        param2="stopped",
                        ServiceName=short,
                    )
                )
        # Boot-time driver loads after each reboot (benign, Microsoft-signed).
        for reboot in profile.reboots:
            for i, (name, signer) in enumerate(BOOT_DRIVERS):
                events.append(
                    driver_load(
                        hid,
                        reboot + timedelta(minutes=2, seconds=i),
                        name,
                        synthetic_hash(f"{hid}:{name}"),
                        signer,
                    )
                )
            events.append(ev(reboot, hid, "Event", 6006, channel=CH_SYSTEM, provider="EventLog"))
            events.append(
                ev(
                    reboot + timedelta(minutes=2),
                    hid,
                    "Event",
                    6005,
                    channel=CH_SYSTEM,
                    provider="EventLog",
                )
            )

    _laptop, desktop, server = profiles
    wed, thu, fri = (START + timedelta(days=d) for d in (1, 2, 3))
    # Benign Defender config change: signature update interval set by the platform team.
    events.append(
        defender_event(
            desktop.host_id,
            at(wed, "11:02", 14),
            5007,
            **{
                "Old Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates"
                r"\SignatureUpdateInterval = 0x0",
                "New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates"
                r"\SignatureUpdateInterval = 0x4",
            },
        )
    )
    # Benign audit policy change on the DC: success and failure auditing *added* for Logon.
    events.append(
        security_event(
            server.host_id,
            at(thu, "09:00", 31),
            4719,
            SubjectUserName="SRV22-LAB-DC$",
            SubcategoryGuid="{0CCE9215-69AE-11D9-BED3-505054503030}",
            Subcategory="Logon",
            AuditPolicyChanges="%%8449, %%8451",
        )
    )
    # Benign BITS start-type change (System 7040).
    events.append(
        system_event(
            desktop.host_id,
            at(fri, "10:14", 3),
            7040,
            param1="Background Intelligent Transfer Service",
            param2="auto start",
            param3="demand start",
            param4="BITS",
            ServiceName="BITS",
        )
    )
    # A new, legitimately signed vendor driver on the desktop (not on any blocklist).
    events.append(
        driver_load(
            desktop.host_id,
            at(thu, "15:03", 40),
            "contosousb.sys",
            synthetic_hash("contosousb.sys"),
            "Contoso Ltd",
        )
    )
    # Docker Desktop rewrites the hosts file for host.docker.internal.
    events.append(
        ev(
            at(wed, "09:12", 5),
            desktop.host_id,
            "DeviceFileEvents",
            ActionType="FileModified",
            FileName="hosts",
            FolderPath=r"C:\Windows\System32\drivers\etc\hosts",
            InitiatingProcessFileName="com.docker.backend.exe",
            InitiatingProcessAccountName="dev",
        )
    )
    # Group Policy refresh re-applies firewall rules: WFP filter adds for Windows services.
    for profile in profiles:
        t = at(thu, "08:47", 12)
        if profile.awake_at(t):
            events.append(
                security_event(
                    profile.host_id,
                    t,
                    5447,
                    ProcessId=1460,
                    ChangeType="Add",
                    FilterName="Core Networking - DNS (UDP-Out)",
                    FilterType="Permit",
                    LayerName="ALE Connect v4",
                    Conditions=r"Application ID: \device\harddiskvolume3\windows\system32"
                    r"\svchost.exe",
                )
            )
    events.sort(key=lambda e: (e["time"], e["host_id"], e["table"]))
    return events


# --------------------------------------------------------------------------- scenarios


@dataclass
class Scenario:
    name: str
    description: str
    expect: list[dict[str, str]] = field(default_factory=list)
    expect_absent: list[str] = field(default_factory=list)
    mask: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    telemetry: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""


@dataclass
class World:
    """What scenario factories can see: host profiles and the baseline telemetry rows."""

    profiles: list[Profile]
    rows: dict[tuple[str, str], dict[str, Any]]

    def row(self, host_id: str, window: datetime) -> dict[str, Any]:
        return json.loads(json.dumps(self.rows[(host_id, iso(window))]))  # deep copy


ScenarioFactory = Callable[[World], Scenario]
SCENARIOS: dict[str, ScenarioFactory] = {}


def scenario(fn: ScenarioFactory) -> ScenarioFactory:
    SCENARIOS[fn.__name__] = fn
    return fn


def mask(host_id: str, start: datetime, end: datetime = END, **kw: Any) -> dict[str, Any]:
    return {"host_id": host_id, "start": iso(start), "end": iso(end), **kw}


def silence_edr(host_id: str, start: datetime, reason: str) -> dict[str, Any]:
    return mask(host_id, start, senses=["edr"], tables=EDR_TABLES, reason=reason)


def wfp_block(host_id: str, t: datetime, binary: str) -> dict[str, Any]:
    return security_event(
        host_id,
        t,
        5447,
        ProcessId=7312,
        ChangeType="Add",
        FilterName="Block outbound",
        FilterType="Block",
        LayerName="ALE Connect v4",
        Conditions=f"Application ID: {MDE_BINARIES[binary]}",
    )


@scenario
def blinded_wfp(world: World) -> Scenario:
    host = "WIN11-LAB-02"
    t0 = at(DAY, "14:02", 9)
    return Scenario(
        name="blinded_wfp",
        description="EDRSilencer-style WFP block filters cut the MDE sensor off from the cloud "
        "on WIN11-LAB-02 at 14:02. The EDR goes silent; event log, Sysmon, network, DNS and "
        "identity carry on.",
        expect=[
            {"detection": "DD-003", "host": host},
            {"detection": "DD-002", "host": host},
            {"detection": "DD-001", "host": host, "min_severity": "critical"},
        ],
        mask=[silence_edr(host, floor_window(t0) + WINDOW, "sensor traffic blocked by WFP")],
        events=[
            wfp_block(host, t0 + timedelta(seconds=i), binary)
            for i, binary in enumerate(MDE_BINARIES)
        ],
    )


@scenario
def laptop_sleep(world: World) -> Scenario:
    host = "WIN11-LAB-01"
    return Scenario(
        name="laptop_sleep",
        description="WIN11-LAB-01 closes its lid for an unusual mid-afternoon block "
        "(13:00-16:30). Every sense goes quiet together, which is what an offline laptop looks "
        "like. Nothing should fire.",
        expect_absent=["*"],
        mask=[
            mask(
                host,
                at(DAY, "13:00"),
                at(DAY, "16:30"),
                senses=["*"],
                tables=["*"],
                reason="laptop asleep",
            )
        ],
    )


@scenario
def log_clear(world: World) -> Scenario:
    host = "WIN11-LAB-02"
    t0 = at(DAY, "15:20", 44)
    return Scenario(
        name="log_clear",
        description="An operator clears the Security and System event logs on WIN11-LAB-02.",
        expect=[{"detection": "DD-009", "host": host}],
        events=[
            security_event(
                host,
                t0,
                1102,
                SubjectUserName="labadmin",
                SubjectDomainName="WIN11-LAB-02",
                SubjectLogonId="0x3e7a1f",
            ),
            ev(
                t0 + timedelta(seconds=2),
                host,
                "Event",
                104,
                channel=CH_SYSTEM,
                provider="Microsoft-Windows-Eventlog",
                Channel="System",
                SubjectUserName="labadmin",
            ),
        ],
    )


@scenario
def rtp_off(world: World) -> Scenario:
    host = "WIN11-LAB-01"
    t0 = at(DAY, "10:41", 5)
    key = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
    return Scenario(
        name="rtp_off",
        description="Real-time protection is switched off on WIN11-LAB-01 with "
        "Set-MpPreference (Tamper Protection off in the lab).",
        expect=[{"detection": "DD-005", "host": host}],
        events=[
            defender_event(
                host,
                t0,
                5007,
                **{
                    "Old Value": rf"{key}\DisableRealtimeMonitoring = 0x0",
                    "New Value": rf"{key}\DisableRealtimeMonitoring = 0x1",
                },
            ),
            defender_event(host, t0 + timedelta(seconds=1), 5001),
            ev(
                t0,
                host,
                "DeviceRegistryEvents",
                ActionType="RegistryValueSet",
                RegistryKey=key.replace("HKLM", "HKEY_LOCAL_MACHINE"),
                RegistryValueName="DisableRealtimeMonitoring",
                RegistryValueData="1",
                PreviousRegistryValueData="0",
                InitiatingProcessFileName="MsMpEng.exe",
            ),
        ],
    )


@scenario
def byovd(world: World) -> Scenario:
    host = "WIN11-LAB-02"
    t0 = at(DAY, "11:15", 22)
    path = r"C:\Users\labadmin\AppData\Local\Temp\ddtest.sys"
    return Scenario(
        name="byovd",
        description="A driver whose hash is on the (test copy of the) vulnerable-driver "
        "blocklist loads on WIN11-LAB-02, then the MDE sensor service dies and the EDR goes "
        "silent. The hash is the clearly fake Kingpin test-driver hash.",
        expect=[
            {"detection": "DD-007", "host": host},
            {"detection": "DD-008", "host": host},
            {"detection": "DD-002", "host": host},
            {"detection": "DD-001", "host": host, "min_severity": "critical"},
        ],
        mask=[silence_edr(host, at(DAY, "11:30"), "sensor process terminated")],
        events=[
            sysmon_event(
                host,
                t0,
                6,
                ImageLoaded=path,
                Hashes=f"SHA256={FAKE_TEST_DRIVER_SHA256.upper()}",
                Signed="true",
                Signature="Daredevil Test Signing",
                SignatureStatus="Valid",
            ),
            ev(
                t0 + timedelta(seconds=1),
                host,
                "DeviceEvents",
                ActionType="DriverLoad",
                FileName="ddtest.sys",
                FolderPath=path,
                SHA256=FAKE_TEST_DRIVER_SHA256,
            ),
            system_event(
                host,
                t0 + timedelta(minutes=2),
                7034,
                param1="Windows Defender Advanced Threat Protection Service",
                param2="1",
                ServiceName="Sense",
            ),
        ],
    )


@scenario
def etw_quiet(world: World) -> Scenario:
    host = "WIN11-LAB-02"
    t0 = at(DAY, "09:30")
    return Scenario(
        name="etw_quiet",
        description="The PowerShell Operational channel is disabled on WIN11-LAB-02 at 09:30. "
        "That channel goes to zero while every other channel on the host keeps logging.",
        expect=[{"detection": "DD-012", "host": host}],
        mask=[mask(host, t0, channels=[CH_POWERSHELL], reason="channel disabled")],
    )


@scenario
def reboot_lag(world: World) -> Scenario:
    host = "WIN11-LAB-02"
    t0 = at(DAY, "10:00")
    boot = world.row(host, t0)
    for key in ("senses", "channels"):
        for name in boot[key]:
            boot[key][name] = int(boot[key][name] * 0.5)
    boot["channels"][CH_SYSTEM] += 38
    boot["senses"]["eventlog"] += 38
    lag = world.row(host, t0 + WINDOW)
    lag["senses"]["edr"] = 0  # sensor still starting: one silent window
    return Scenario(
        name="reboot_lag",
        description="WIN11-LAB-02 reboots for an update at 10:00 and the MDE sensor takes one "
        "full window to reconnect. One silent EDR window is not a gap.",
        expect_absent=["*"],
        mask=[
            mask(host, t0 + WINDOW, t0 + 2 * WINDOW, tables=EDR_TABLES, reason="sensor starting")
        ],
        telemetry=[boot, lag],
        events=[
            ev(
                t0 + timedelta(minutes=1),
                host,
                "Event",
                6006,
                channel=CH_SYSTEM,
                provider="EventLog",
            ),
            ev(
                t0 + timedelta(minutes=4),
                host,
                "Event",
                6005,
                channel=CH_SYSTEM,
                provider="EventLog",
            ),
        ]
        + [
            driver_load(
                host,
                t0 + timedelta(minutes=4, seconds=i),
                name,
                synthetic_hash(f"{host}:{name}"),
                signer,
            )
            for i, (name, signer) in enumerate(BOOT_DRIVERS)
        ],
    )


@scenario
def rtp_restore(world: World) -> Scenario:
    host = "WIN11-LAB-01"
    t0 = at(DAY, "09:12", 40)
    key = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
    return Scenario(
        name="rtp_restore",
        description="An administrator turns real-time protection back on for WIN11-LAB-01 "
        "(5007 from 0x1 to 0x0, then 5000). Re-enabling protection is not tampering.",
        expect_absent=["*"],
        events=[
            defender_event(
                host,
                t0,
                5007,
                **{
                    "Old Value": rf"{key}\DisableRealtimeMonitoring = 0x1",
                    "New Value": rf"{key}\DisableRealtimeMonitoring = 0x0",
                },
            ),
            defender_event(host, t0 + timedelta(seconds=1), 5000),
        ],
    )


@scenario
def log_rollover(world: World) -> Scenario:
    host = "SRV22-LAB-DC"
    t0 = at(DAY, "06:30", 2)
    return Scenario(
        name="log_rollover",
        description="The domain controller's Security log fills up and is archived "
        "automatically (Security 1105). Retention working as designed is not log clearing.",
        expect_absent=["*"],
        events=[
            security_event(
                host,
                t0,
                1105,
                Channel="Security",
                BackupPath=r"C:\Windows\System32\Winevt\Logs\Archive-Security-2026-11-09-06-30-02-117.evtx",
            )
        ],
    )


# --------------------------------------------------------------------------- writer


def _dump_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
    path.write_text(text, encoding="utf-8", newline="\n")


def _dump_yaml(path: Path, data: dict[str, Any]) -> None:
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_baseline(out: Path, profiles: list[Profile], telemetry: list[dict[str, Any]]) -> None:
    target = out / "baseline"
    target.mkdir(parents=True, exist_ok=True)
    _dump_yaml(
        target / "manifest.yaml",
        {
            "name": "baseline",
            "description": "Three lab hosts, seven days of normal multi-sense telemetry "
            "(synthetic). No attack activity: every detection must stay quiet.",
            "start": iso(START),
            "end": iso(END),
            "window_minutes": 15,
            "simulated": True,
            "expect": [],
            "expect_absent": ["*"],
            "notes": "Generated by tests/fixtures/gen.py. Do not edit by hand.",
        },
    )
    _dump_jsonl(target / "hosts.jsonl", [p.host_row() for p in profiles])
    _dump_jsonl(target / "telemetry.jsonl", telemetry)
    _dump_jsonl(target / "events.jsonl", baseline_events(profiles))


def write_scenario(out: Path, sc: Scenario) -> None:
    target = out / sc.name
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    manifest: dict[str, Any] = {
        "name": sc.name,
        "description": sc.description,
        "base": "../baseline",
        "start": iso(START),
        "end": iso(END),
        "window_minutes": 15,
        "simulated": True,
        "mask": sc.mask,
        "expect": sc.expect,
        "expect_absent": sc.expect_absent,
        "notes": sc.notes or "Generated by tests/fixtures/gen.py. Do not edit by hand.",
    }
    _dump_yaml(target / "manifest.yaml", manifest)
    if sc.events:
        _dump_jsonl(target / "events.jsonl", sorted(sc.events, key=lambda e: e["time"]))
    if sc.telemetry:
        _dump_jsonl(target / "telemetry.jsonl", sc.telemetry)


def check_catalog() -> None:
    """Fixture constants must agree with the product catalog every detection reads."""
    catalog = load_catalog()
    for binary in MDE_BINARIES:
        assert catalog.binary_in(binary), f"{binary} missing from security_products.yaml"
    for domain in EDR_DOMAINS:
        assert catalog.is_edr_domain(domain), f"{domain} missing from security_products.yaml"


def generate(out: Path) -> list[str]:
    check_catalog()
    profiles = build_profiles()
    telemetry = baseline_telemetry(profiles)
    write_baseline(out, profiles, telemetry)
    world = World(profiles, {(r["host_id"], r["window_start"]): r for r in telemetry})
    names = ["baseline"]
    for name, factory in SCENARIOS.items():
        write_scenario(out, factory(world))
        names.append(name)
    return names


def fixture_files(root: Path, names: list[str]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for name in names:
        for path in sorted((root / name).rglob("*")):
            if path.is_file():
                files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--out", type=Path, default=HERE)
    parser.add_argument("--check", action="store_true", help="fail if committed files differ")
    args = parser.parse_args(argv)
    if args.check:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            names = generate(Path(tmp))
            fresh = fixture_files(Path(tmp), names)
        current = fixture_files(args.out, names)
        stale = sorted(k for k in fresh.keys() | current.keys() if fresh.get(k) != current.get(k))
        for name in stale:
            print(f"stale fixture: {name}", file=sys.stderr)
        return 1 if stale else 0
    names = generate(args.out)
    print(f"wrote {len(names)} fixtures to {args.out}: {', '.join(names)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
