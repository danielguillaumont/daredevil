"""Live Kingpin plumbing: PowerShell remoting to the lab and Sentinel alert polling.

``RemotingLabExecutor`` copies the technique folder and ``lab/tools`` to the target over a
PSSession (WinRM, HTTPS by default) and runs ``emulate.ps1`` / ``revert.ps1`` there, so the
scripts' own safety checks (``Assert-LabHost``) run on the VM itself. Checkpoints go through
``lab/hyperv/LabCheckpoint.ps1`` on the Hyper-V host (``kingpin.hyperv_host``, or this machine),
or, for the Azure lab, ``lab/azure/AzureCheckpoint.ps1`` on this machine (OS-disk snapshots
through the Azure CLI). A host can be reached through a configured address
(``kingpin.addresses``).
Hosts, run IDs and technique IDs are validated before they reach a command line; credentials
travel in the child process environment only.

``SentinelAlertPoller`` is a read-only ``SecurityAlert`` query.

Nothing here runs in the offline test suite except against fake runners.
"""

from __future__ import annotations

import functools
import json
import os
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from daredevil.config import project_root
from daredevil.kingpin.probes import ProcessRunner, _default_runner, powershell, safe_address
from daredevil.kingpin.runner import Alert
from daredevil.sources.loganalytics import QueryRunner

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
TECHNIQUE = re.compile(r"^KP-[A-Z]+-[A-Z0-9]+$")
RESOURCE_GROUP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.()-]{0,88}[A-Za-z0-9_()-]$")
REMOTE_ROOT = r"C:\Daredevil\lab"

# Runs DAREDEVIL_COMMAND in the lab folder, either locally or in a PSSession after copying the
# listed lab subfolders there. VERIFY-IN-LAB: Copy-Item -ToSession on the lab VMs.
DRIVER = r"""
$ErrorActionPreference = 'Stop'
$command = $env:DAREDEVIL_COMMAND
$items = @($env:DAREDEVIL_COPY | ConvertFrom-Json)
if (-not $env:DAREDEVIL_TARGET) {
    Set-Location $env:DAREDEVIL_LAB_DIR
    & ([scriptblock]::Create($command))
    return
}
$params = @{ ComputerName = $env:DAREDEVIL_TARGET }
if ($env:DAREDEVIL_REMOTING_SSL -eq '1') { $params.UseSSL = $true }
if ($env:DAREDEVIL_SKIP_CERT_CHECK -eq '1') {
    $params.SessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck
}
if ($env:DAREDEVIL_LAB_USER) {
    $secret = ConvertTo-SecureString $env:DAREDEVIL_LAB_PASSWORD -AsPlainText -Force
    $params.Credential = [pscredential]::new($env:DAREDEVIL_LAB_USER, $secret)
}
$root = $env:DAREDEVIL_REMOTE_ROOT
$session = New-PSSession @params
try {
    foreach ($item in $items) {
        $destination = Split-Path -Parent (Join-Path $root $item)
        Invoke-Command -Session $session -ScriptBlock {
            New-Item -ItemType Directory -Force -Path $using:destination | Out-Null
        }
        Copy-Item -ToSession $session -Path (Join-Path $env:DAREDEVIL_LAB_DIR $item) `
            -Destination $destination -Recurse -Force
    }
    Invoke-Command -Session $session -ScriptBlock {
        Set-Location $using:root
        & ([scriptblock]::Create($using:command))
    }
}
finally {
    Remove-PSSession $session
}
"""


def _safe(value: str, what: str, pattern: re.Pattern[str] = SAFE_NAME) -> str:
    if not pattern.match(value):
        raise ValueError(f"refusing unsafe {what} {value!r}")
    return value


class RemotingLabExecutor:
    """``LabExecutor`` over PowerShell remoting. VM names equal lab host names."""

    def __init__(
        self,
        *,
        hyperv_host: str | None = None,
        use_ssl: bool = True,
        lab_dir: Path | None = None,
        runner: ProcessRunner | None = None,
        platform: Literal["hyperv", "azure"] = "hyperv",
        azure_resource_group: str | None = None,
        addresses: Mapping[str, str] | None = None,
        skip_cert_check: bool = False,
        timeout_s: int = 900,
    ) -> None:
        self.hyperv_host = _safe(hyperv_host, "Hyper-V host") if hyperv_host else None
        if platform == "azure" and not azure_resource_group:
            raise ValueError("the Azure lab needs kingpin.azure_resource_group")
        self.platform = platform
        self.resource_group = (
            _safe(azure_resource_group, "resource group", RESOURCE_GROUP)
            if azure_resource_group
            else None
        )
        self.addresses = {k.upper(): safe_address(v) for k, v in (addresses or {}).items()}
        self.skip_cert_check = skip_cert_check
        self.use_ssl = use_ssl
        self.lab_dir = lab_dir or project_root() / "lab"
        # One step (a checkpoint, a restore, a script) may take this long. An Azure restore
        # deallocates, swaps the disk and starts the VM: minutes, not the probes' 120 s.
        self._runner = runner or functools.partial(_default_runner, timeout=timeout_s)

    def _invoke(self, target: str | None, command: str, copy: Sequence[str]) -> str:
        env: Mapping[str, str] = {
            **os.environ,
            "DAREDEVIL_TARGET": target or "",
            "DAREDEVIL_COMMAND": command,
            "DAREDEVIL_COPY": json.dumps(list(copy)),
            "DAREDEVIL_LAB_DIR": str(self.lab_dir),
            "DAREDEVIL_REMOTE_ROOT": REMOTE_ROOT,
            "DAREDEVIL_REMOTING_SSL": "1" if self.use_ssl else "0",
            "DAREDEVIL_SKIP_CERT_CHECK": "1" if self.skip_cert_check else "0",
        }
        argv = [powershell(), "-NoProfile", "-NonInteractive", "-Command", DRIVER]
        proc = self._runner(argv, env)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or "remoting failed").strip())
        return proc.stdout or ""

    def _checkpoint(self, verb: Literal["Save", "Restore"], host: str, run_id: str) -> None:
        vm, run = _safe(host, "host"), _safe(run_id, "run id")
        if self.platform == "azure":
            # Runs on this machine with the operator's `az login`; no remoting involved.
            command = (
                ". .\\azure\\AzureCheckpoint.ps1; "
                f"{verb}-LabCheckpoint -VmName '{vm}' -RunId '{run}' "
                f"-ResourceGroup '{self.resource_group}' -Confirm:$false"
            )
            self._invoke(None, command, [])
            return
        command = (
            ". .\\hyperv\\LabCheckpoint.ps1; "
            f"{verb}-LabCheckpoint -VmName '{vm}' -RunId '{run}' -Confirm:$false"
        )
        self._invoke(self.hyperv_host, command, ["tools", "hyperv"])

    def checkpoint(self, host: str, run_id: str) -> None:
        self._checkpoint("Save", host, run_id)

    def restore(self, host: str, run_id: str) -> None:
        self._checkpoint("Restore", host, run_id)

    def run_script(self, host: str, technique_id: str, script: Literal["emulate", "revert"]) -> str:
        target = self.addresses.get(_safe(host, "host").upper(), host)
        technique = _safe(technique_id, "technique", TECHNIQUE)
        if script not in ("emulate", "revert"):
            raise ValueError(f"unknown script {script!r}")
        command = f"& .\\emulations\\{technique}\\{script}.ps1 -Confirm:$false"
        return self._invoke(target, command, ["tools", f"emulations/{technique}"])


def alert_query(alert_name: str, host: str, since: datetime) -> str:
    """KQL for the first matching Sentinel alert on ``host`` since ``since`` (read-only)."""
    # json.dumps gives a double-quoted literal with backslash escapes, which KQL accepts.
    name, short = json.dumps(alert_name), json.dumps(host.split(".")[0].upper())
    stamp = since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    # VERIFY-IN-LAB: the host appears in CompromisedEntity or the Entities JSON of
    # Daredevil's scheduled-rule alerts (entity mapping on the Host column).
    return f"""SecurityAlert
| where TimeGenerated >= datetime({stamp})
| where AlertName == {name}
| where toupper(CompromisedEntity) startswith {short} or toupper(Entities) has {short}
| summarize arg_min(TimeGenerated, SystemAlertId)
| where isnotempty(SystemAlertId)
| project TimeGenerated, SystemAlertId"""


class SentinelAlertPoller:
    def __init__(self, runner: QueryRunner) -> None:
        self._runner = runner

    def find_alert(self, alert_name: str, host: str, since: datetime) -> Alert | None:
        end = datetime.now(UTC) + timedelta(minutes=5)
        rows = self._runner.run(alert_query(alert_name, host, since), since, end)
        for row in rows:
            ref, when = row.get("SystemAlertId"), row.get("TimeGenerated")
            if ref and isinstance(when, datetime):
                return Alert(ref=str(ref), time=when)
        return None
