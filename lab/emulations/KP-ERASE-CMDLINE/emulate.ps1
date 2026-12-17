<#
.SYNOPSIS
    KP-ERASE-CMDLINE: sets ProcessCreationIncludeCmdLine_Enabled to 0 on a lab VM.

.DESCRIPTION
    Emulates an intruder removing command lines from process creation events (T1685.001,
    T1112) with the built-in registry cmdlets. The previous value is saved first so revert.ps1
    restores exactly what was there. Expected telemetry: Sysmon 13 or DeviceRegistryEvents on
    the Audit policy key (DD-025, medium).

.PARAMETER StatePath
    Where to save the pre-change value for revert.ps1.

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-ERASE-CMDLINE.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

$script:AuditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$script:ValueName = 'ProcessCreationIncludeCmdLine_Enabled'

function Invoke-KpEraseCmdline {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $StatePath)
    Assert-LabHost
    $before = $null
    if (Test-Path $script:AuditKey) {
        $item = Get-ItemProperty -Path $script:AuditKey -Name $script:ValueName -ErrorAction SilentlyContinue
        if ($item) { $before = [int]$item.$($script:ValueName) }
    }
    if (-not $PSCmdlet.ShouldProcess($script:AuditKey, "Set $($script:ValueName) = 0")) { return }

    $folder = Split-Path -Parent $StatePath
    if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    [ordered]@{ technique = 'KP-ERASE-CMDLINE'; value = $before } |
        ConvertTo-Json | Set-Content -Path $StatePath -Encoding utf8
    if (-not (Test-Path $script:AuditKey)) { New-Item -Path $script:AuditKey -Force | Out-Null }
    Set-ItemProperty -Path $script:AuditKey -Name $script:ValueName -Value 0 -Type DWord
    Write-LabLog 'Command-line logging turned off (expect Sysmon 13 / DeviceRegistryEvents, DD-025)'
    [pscustomobject]@{ Technique = 'KP-ERASE-CMDLINE'; Applied = $true; Previous = $before }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseCmdline -StatePath $StatePath
}
