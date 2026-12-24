"""Read-only lab-marker probes used by the guard.

``RemotingMarkerProbe`` reads ``HKLM\\SOFTWARE\\Daredevil\\Lab`` over PowerShell remoting
(WinRM, HTTPS by default). The target and credentials travel in environment variables of the
child process, never on its command line. The remote side also reports its computer name: when
a host is reached through a configured address (``kingpin.addresses``), a different name is a
refusal, so a wrong or reassigned IP can't borrow another machine's marker. ``device_tags``
comes from a *live* telemetry source (MDE ``DeviceInfo.DeviceTags``); fixture data can never
vouch for a real host.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence

from daredevil.sources.base import TelemetrySource

ProcessRunner = Callable[[Sequence[str], Mapping[str, str]], subprocess.CompletedProcess[str]]

READ_MARKER = r"""
$ErrorActionPreference = 'Stop'
$params = @{
    ComputerName = $env:DAREDEVIL_PROBE_TARGET
    ScriptBlock  = {
        "host=$env:COMPUTERNAME"
        $item = Get-ItemProperty 'HKLM:\SOFTWARE\Daredevil' -Name Lab -ErrorAction Ignore
        if ($null -eq $item) { 'absent' } else { [string]$item.Lab }
    }
}
if ($env:DAREDEVIL_PROBE_SSL -eq '1') { $params.UseSSL = $true }
if ($env:DAREDEVIL_SKIP_CERT_CHECK -eq '1') {
    $params.SessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck
}
if ($env:DAREDEVIL_LAB_USER) {
    $secret = ConvertTo-SecureString $env:DAREDEVIL_LAB_PASSWORD -AsPlainText -Force
    $params.Credential = [pscredential]::new($env:DAREDEVIL_LAB_USER, $secret)
}
Invoke-Command @params
"""


def _default_runner(
    args: Sequence[str], env: Mapping[str, str], timeout: float = 120
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args), capture_output=True, text=True, check=False, env=dict(env), timeout=timeout
    )


HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9-]{1,63})*$")


def safe_address(value: str) -> str:
    """An IP address or DNS name, safe to hand to PowerShell remoting."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not HOSTNAME.match(value):
        raise ValueError(f"refusing unsafe address {value!r}")
    return value


def powershell() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "pwsh"


class RemotingMarkerProbe:
    def __init__(
        self,
        source: TelemetrySource | None = None,
        *,
        use_ssl: bool = True,
        addresses: Mapping[str, str] | None = None,
        skip_cert_check: bool = False,
        runner: ProcessRunner | None = None,
    ) -> None:
        if source is not None and source.simulated:
            raise ValueError("device tags must come from a live source, not fixture data")
        self._source = source
        self._use_ssl = use_ssl
        self._addresses = {k.upper(): safe_address(v) for k, v in (addresses or {}).items()}
        self._skip_cert_check = skip_cert_check
        self._runner = runner or _default_runner

    def registry_marker(self, host: str) -> int | None:
        address = self._addresses.get(host.upper())
        env = {
            **os.environ,
            "DAREDEVIL_PROBE_TARGET": address or host,
            "DAREDEVIL_PROBE_SSL": "1" if self._use_ssl else "0",
            "DAREDEVIL_SKIP_CERT_CHECK": "1" if self._skip_cert_check else "0",
        }
        argv = [powershell(), "-NoProfile", "-NonInteractive", "-Command", READ_MARKER]
        proc = self._runner(argv, env)
        if proc.returncode != 0:
            raise ConnectionError((proc.stderr or proc.stdout or "remoting failed").strip())
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        names = [line[5:] for line in lines if line.startswith("host=")]
        if address is not None and [n.upper() for n in names] != [host.split(".")[0].upper()]:
            answered = names[0] if names else "no computer name"
            raise ConnectionError(f"{address} answered as {answered}, not {host}")
        lines = [line for line in lines if not line.startswith("host=")]
        value = lines[-1] if lines else "absent"
        if value == "absent":
            return None
        try:
            return int(value)
        except ValueError:
            return None

    def device_tags(self, host: str) -> frozenset[str]:
        if self._source is None:
            return frozenset()
        for known in self._source.hosts():
            if known.host_id == host:
                return frozenset(known.tags)
        return frozenset()
