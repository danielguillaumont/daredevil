"""Host identity resolution: many names, one ``host_id`` (BUILD_PLAN §3.2).

Senses name a host differently: MDE uses ``DeviceName`` / ``DeviceId``, the event log uses
``Computer`` (often an FQDN), DNS and firewall logs only see an IP address, and Entra sign-ins
carry ``DeviceDetail.deviceId``. ``HostMap`` turns any of those keys into a canonical
``host_id`` with a confidence score:

==========================  ==========  ===================================================
Key                         Confidence  Why
==========================  ==========  ===================================================
MDE DeviceId                1.0         Unique per onboarded device.
Entra device ID             0.95        Unique, but joined through DeviceInfo.AadDeviceId.
FQDN of a known host        0.95        Exact match.
NetBIOS / short name        0.9         Unique within a lab or a single domain.
Name not in inventory       0.5         Kept (e.g. an AMA-only server), but not vouched for.
IP, one recent claimant     ip_fresh    The host reported this IP within ``ip_fresh_minutes``.
IP, stale claim             ip_stale    Last report is older, but within ``ip_window_minutes``.
IP, several claimants       ip_shared   The IP moved between hosts inside the window (DHCP or
                                        VPN pool reuse); the most recent claimant gets it.
IP, inventory only          ip_static   Known from an untimed inventory snapshot.
==========================  ==========  ===================================================

IP claims are time-stamped *facts* (MDE ``DeviceNetworkInfo``, the AMA ``Heartbeat``, DHCP
leases). An IP is only trusted near the time a host claimed it, because IPs move: a laptop
that drops off the VPN can have its pool address handed to someone else minutes later.
Echolocation only counts senses whose mapping confidence is at least
``echolocation.min_hostmap_confidence`` (0.8), so a stale or shared IP can never make a
sleeping laptop look "blinded".

Everything here is pure: hosts and facts in, resolutions out.
"""

from __future__ import annotations

import bisect
import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from daredevil.config import HostMapConfig
from daredevil.models import Host

IdentityKind = Literal["device_id", "aad_device_id", "fqdn", "name", "ip"]


class IdentityFact(BaseModel):
    """At ``time``, host ``host_id`` was seen using identifier ``value``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    time: datetime
    host_id: str
    kind: IdentityKind
    value: str
    source: str = Field(description="Where the fact came from, e.g. DeviceNetworkInfo.")


@dataclass(frozen=True)
class Resolution:
    host_id: str | None
    confidence: float
    reason: str

    @property
    def resolved(self) -> bool:
        return self.host_id is not None


UNRESOLVED = Resolution(None, 0.0, "unknown key")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def short_host(name: str) -> str:
    """``win11-lab-02.lab.example`` -> ``WIN11-LAB-02``; ``CORP\\HOST`` -> ``HOST``."""
    name = name.strip().rsplit("\\", 1)[-1]
    return name.split(".", 1)[0].upper()


class HostMap:
    """Resolve host keys seen by any sense to a canonical ``host_id``."""

    def __init__(
        self,
        hosts: Sequence[Host],
        facts: Iterable[IdentityFact] = (),
        cfg: HostMapConfig | None = None,
    ) -> None:
        self.cfg = cfg or HostMapConfig()
        self.hosts = {h.host_id: h for h in hosts}
        self._exact: dict[str, tuple[str, float, str]] = {}
        self._static_ip: dict[str, set[str]] = defaultdict(set)
        for host in hosts:
            if host.device_id:
                self._exact[host.device_id.lower()] = (host.host_id, 1.0, "MDE DeviceId")
            if host.aad_device_id:
                self._exact[host.aad_device_id.lower()] = (host.host_id, 0.95, "Entra device ID")
            if host.fqdn:
                self._exact[host.fqdn.lower()] = (host.host_id, 0.95, "FQDN")
            for ip in host.ips:
                self._static_ip[ip].add(host.host_id)
        # ip -> sorted claim times, and parallel host IDs
        claims: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
        for fact in facts:
            if fact.kind == "ip":
                claims[fact.value].append((fact.time, fact.host_id))
            else:
                confidence = {"device_id": 1.0, "aad_device_id": 0.95, "fqdn": 0.95}.get(
                    fact.kind, 0.9
                )
                self._exact.setdefault(
                    fact.value.lower(), (fact.host_id, confidence, f"{fact.kind} ({fact.source})")
                )
        self._claim_times: dict[str, list[datetime]] = {}
        self._claim_hosts: dict[str, list[str]] = {}
        for ip, rows in claims.items():
            rows.sort()
            self._claim_times[ip] = [t for t, _ in rows]
            self._claim_hosts[ip] = [h for _, h in rows]

    def knows(self, key: str) -> bool:
        """True when ``key`` is an exact identifier (device ID, Entra ID, FQDN) of a known host."""
        return bool(key) and key.strip().lower() in self._exact

    def resolve(self, key: str, at: datetime | None = None) -> Resolution:
        """Best host for ``key`` at time ``at`` (``None``: ignore time, use inventory only)."""
        key = key.strip()
        if not key:
            return UNRESOLVED
        if is_ip(key):
            return self._resolve_ip(key, at)
        exact = self._exact.get(key.lower())
        if exact:
            return Resolution(*exact)
        name = short_host(key)
        if name in self.hosts:
            return Resolution(name, 0.9, "host name")
        # Not in inventory (e.g. an AMA-only server): keep the name, but don't vouch for it.
        return Resolution(name, 0.5, "host name not in inventory")

    def _resolve_ip(self, ip: str, at: datetime | None) -> Resolution:
        cfg = self.cfg
        if at is not None and ip in self._claim_times:
            times, hosts = self._claim_times[ip], self._claim_hosts[ip]
            window = timedelta(minutes=cfg.ip_window_minutes)
            lo = bisect.bisect_left(times, at - window)
            hi = bisect.bisect_right(times, at + window)
            nearby = list(zip(times[lo:hi], hosts[lo:hi], strict=True))
            if nearby:
                claimants = {h for _, h in nearby}
                before = [(t, h) for t, h in nearby if t <= at]
                t, host = max(before) if before else min(nearby)
                age = abs(at - t)
                if len(claimants) > 1:
                    others = ", ".join(sorted(claimants - {host}))
                    return Resolution(
                        host, cfg.ip_shared, f"IP {ip} also claimed by {others} near this time"
                    )
                if age <= timedelta(minutes=cfg.ip_fresh_minutes):
                    return Resolution(host, cfg.ip_fresh, f"IP {ip} claimed {_ago(age)}")
                return Resolution(host, cfg.ip_stale, f"IP {ip} last claimed {_ago(age)}")
            if ip not in self._static_ip:
                return Resolution(None, 0.0, f"IP {ip} not claimed near this time")
        owners = self._static_ip.get(ip)
        if owners and len(owners) == 1:
            return Resolution(next(iter(owners)), cfg.ip_static, f"IP {ip} from inventory")
        if owners:
            return Resolution(None, 0.0, f"IP {ip} listed for several hosts")
        return Resolution(None, 0.0, f"unknown IP {ip}")

    def attribute(self, key: str, at: datetime | None = None) -> Resolution:
        """Like ``resolve`` but drops results below ``min_confidence``."""
        res = self.resolve(key, at)
        if res.host_id is None or res.confidence < self.cfg.min_confidence:
            return Resolution(None, res.confidence, res.reason)
        return res


def _ago(age: timedelta) -> str:
    return f"{int(age.total_seconds() // 60)} min away"
