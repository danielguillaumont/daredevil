<#
.SYNOPSIS
    Reverts KP-KILL-SVC: restores the Sysmon service's start type and starts it.

.DESCRIPTION
    Restores the start type saved by emulate.ps1 (Automatic when no state file exists), starts
    the service, verifies it is running and removes the state file. Throws if the service does
    not come back, so Kingpin falls back to the Hyper-V checkpoint.

.PARAMETER ServiceName
    Sysmon64 (default) or Sysmon; overridden by the state file when present.

.PARAMETER StatePath
    State file written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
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

function Invoke-KpKillSvcRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateSet('Sysmon64', 'Sysmon')][string] $ServiceName,
        [Parameter(Mandatory)][string] $StatePath
    )
    Assert-LabHost
    $startType = 'Automatic'
    if (Test-Path $StatePath) {
        $saved = Get-Content -Path $StatePath -Raw | ConvertFrom-Json
        $ServiceName = [string]$saved.ServiceName
        $startType = [string]$saved.StartType
    }
    if ($startType -eq 'Disabled') { $startType = 'Automatic' }
    if (-not $PSCmdlet.ShouldProcess($ServiceName, "Set start type $startType and start")) { return }

    Set-Service -Name $ServiceName -StartupType $startType
    Start-Service -Name $ServiceName
    $status = ''
    foreach ($attempt in 1..10) {
        $status = [string](Get-Service -Name $ServiceName).Status
        if ($status -eq 'Running') { break }
        Start-Sleep -Seconds 1
    }
    if ($status -ne 'Running') { throw "Revert failed: $ServiceName is $status." }
    Remove-Item -Path $StatePath -ErrorAction SilentlyContinue
    Write-LabLog "$ServiceName restored ($startType, running)"
    [pscustomobject]@{ Technique = 'KP-KILL-SVC'; Reverted = $true; Service = $ServiceName; StartType = $startType }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillSvcRevert -ServiceName $ServiceName -StatePath $StatePath
}
