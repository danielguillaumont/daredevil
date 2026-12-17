<#
.SYNOPSIS
    KP-KILL-SAFEBOOT: sets the lab VM's next boot to safe mode with network. Does not reboot.

.DESCRIPTION
    Emulates T1688 Safe Mode Boot with the built-in bcdedit: `bcdedit /set {current} safeboot
    network`. Expected telemetry: a process start of bcdedit.exe with that command line
    (DD-023). Nothing reboots; revert.ps1 deletes the value. If the value was already set,
    the emulation refuses to run so revert cannot remove someone else's setting.

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Test-KpSafeBootSet {
    [CmdletBinding()]
    param()
    $enum = @(Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/enum', '{current}')) -join "`n"
    return $enum -match '(?m)^\s*safeboot\s'
}

function Invoke-KpKillSafeBoot {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-LabHost
    if (Test-KpSafeBootSet) {
        throw 'safeboot is already set on this host; refusing to run (revert would remove it).'
    }
    if (-not $PSCmdlet.ShouldProcess('{current}', 'bcdedit /set safeboot network')) { return }
    Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/set', '{current}', 'safeboot', 'network') |
        Out-Null
    Write-LabLog 'Next boot set to safe mode (no reboot; expect DD-023). Run revert.ps1 before any reboot.'
    [pscustomobject]@{ Technique = 'KP-KILL-SAFEBOOT'; Applied = $true }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillSafeBoot
}
