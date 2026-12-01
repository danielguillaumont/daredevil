"""Read-only lab-marker probes used by the guard.

``RemotingMarkerProbe`` reads ``HKLM\\SOFTWARE\\Daredevil\\Lab`` over PowerShell remoting
(WinRM, HTTPS by default). The target and credentials travel in environment variables of the
child process, never on its command line. ``device_tags`` comes from a *live* telemetry source
(MDE ``DeviceInfo.DeviceTags``); fixture data can never vouch for a real host.
"""

from __future__ import annotations

import os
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
        $item = Get-ItemProperty 'HKLM:\SOFTWARE\Daredevil' -Name Lab -ErrorAction Ignore
        if ($null -eq $item) { 'absent' } else { [string]$item.Lab }
    }
}
if ($env:DAREDEVIL_PROBE_SSL -eq '1') { $params.UseSSL = $true }
if ($env:DAREDEVIL_LAB_USER) {
    $secret = ConvertTo-SecureString $env:DAREDEVIL_LAB_PASSWORD -AsPlainText -Force
    $params.Credential = [pscredential]::new($env:DAREDEVIL_LAB_USER, $secret)
}
Invoke-Command @params
"""


def _default_runner(
    args: Sequence[str], env: Mapping[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args), capture_output=True, text=True, check=False, env=dict(env), timeout=120
    )


def powershell() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "pwsh"


class RemotingMarkerProbe:
    def __init__(
        self,
        source: TelemetrySource | None = None,
        *,
        use_ssl: bool = True,
        runner: ProcessRunner | None = None,
    ) -> None:
        if source is not None and source.simulated:
            raise ValueError("device tags must come from a live source, not fixture data")
        self._source = source
        self._use_ssl = use_ssl
        self._runner = runner or _default_runner

    def registry_marker(self, host: str) -> int | None:
        env = {
            **os.environ,
            "DAREDEVIL_PROBE_TARGET": host,
            "DAREDEVIL_PROBE_SSL": "1" if self._use_ssl else "0",
        }
        argv = [powershell(), "-NoProfile", "-NonInteractive", "-Command", READ_MARKER]
        proc = self._runner(argv, env)
        if proc.returncode != 0:
            raise ConnectionError((proc.stderr or proc.stdout or "remoting failed").strip())
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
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
