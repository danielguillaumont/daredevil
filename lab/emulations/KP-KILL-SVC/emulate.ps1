<#
.SYNOPSIS
    KP-KILL-SVC: disables and stops the Sysmon service on a Daredevil lab VM.

.DESCRIPTION
    Emulates T1562.001 / T1489 with the built-in Set-Service and Stop-Service cmdlets. Sysmon
    is the target because Defender's own services are protected (Tamper Protection, PPL) and
    cannot be stopped this way. Expected telemetry: System 7040 (start type changed to
    disabled), Sysmon 4 (state Stopped) and System 7036 (stopped), which DD-008 and DD-011 alert
    on; then the Sysmon channel goes silent (DD-002).

    The service's start type is saved to -StatePath first so revert.ps1 restores it exactly.
    Only Sysmon services are allowed. Refuses to run anywhere but a marked lab host.

.PARAMETER ServiceName
    Sysmon64 (default) or Sysmon.

.PARAMETER StatePath
    Where to save the original start type for revert.ps1.

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Sysmon64', 'Sysmon')][string] $ServiceName = 'Sysmon64',
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-KILL-SVC.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpKillSvc {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateSet('Sysmon64', 'Sysmon')][string] $ServiceName,
        [Parameter(Mandatory)][string] $StatePath
    )
    Assert-LabHost
    $service = Get-Service -Name $ServiceName
    if (-not $PSCmdlet.ShouldProcess($ServiceName, 'Disable and stop the service')) { return }

    $folder = Split-Path -Parent $StatePath
    if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    $state = [ordered]@{
        technique   = 'KP-KILL-SVC'
        ServiceName = $ServiceName
        StartType   = [string]$service.StartType
        savedAt     = (Get-Date).ToUniversalTime().ToString('o')
    }
    $state | ConvertTo-Json | Set-Content -Path $StatePath -Encoding utf8

    Set-Service -Name $ServiceName -StartupType Disabled
    Stop-Service -Name $ServiceName -Force
    $status = [string](Get-Service -Name $ServiceName).Status
    Write-LabLog "$ServiceName is $status and disabled (expect 7040, 7036, Sysmon 4: DD-008, DD-011)"
    [pscustomobject]@{ Technique = 'KP-KILL-SVC'; Service = $ServiceName; Status = $status }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillSvc -ServiceName $ServiceName -StatePath $StatePath
}
