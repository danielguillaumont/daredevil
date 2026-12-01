<#
.SYNOPSIS
    KP-ERASE-SYSMON: loads a near-empty Sysmon configuration on a Daredevil lab VM.

.DESCRIPTION
    Emulates T1685 (Disable or Modify Tools) with Sysmon's own command line
    (sysmon -c <config>). The minimal configuration in this folder keeps Sysmon running but records almost nothing. Expected
    telemetry: Sysmon 16 with a configuration hash the host has never reported, which DD-011
    alerts on; the Sysmon channel volume then drops (DD-002).

    Refuses to run anywhere but a marked lab host.

.PARAMETER ConfigPath
    The quiet configuration to load. Default: minimal-config.xml next to this script.

.PARAMETER SysmonExe
    Sysmon executable (installed to the Windows folder by Install-LabSysmon.ps1).

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'minimal-config.xml'),
    [string] $SysmonExe = 'Sysmon64.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpEraseSysmon {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $ConfigPath,
        [Parameter(Mandatory)][string] $SysmonExe
    )
    Assert-LabHost
    if (-not (Test-Path $ConfigPath)) { throw "Configuration not found: $ConfigPath" }
    if (-not $PSCmdlet.ShouldProcess($SysmonExe, "Load configuration $ConfigPath")) { return }

    Invoke-LabNative -FilePath $SysmonExe -ArgumentList @('-c', $ConfigPath) | Out-Null
    Write-LabLog 'Minimal Sysmon configuration loaded (expect Sysmon 16 with an unknown hash, DD-011)'
    [pscustomobject]@{ Technique = 'KP-ERASE-SYSMON'; Config = $ConfigPath }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseSysmon -ConfigPath $ConfigPath -SysmonExe $SysmonExe
}
