<#
.SYNOPSIS
    Reverts KP-DECEIVE-RTP: restores Microsoft Defender real-time protection.

.DESCRIPTION
    Restores the DisableRealtimeMonitoring value saved by emulate.ps1 (real-time protection on
    when no state file exists), verifies the result and removes the state file. Throws if real
    time protection should be on but is not, so Kingpin marks the run as not reverted and
    falls back to the Hyper-V checkpoint.

.PARAMETER StatePath
    State file written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-DECEIVE-RTP.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpDeceiveRtpRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $StatePath)
    Assert-LabHost
    $disable = $false
    if (Test-Path $StatePath) {
        $saved = Get-Content -Path $StatePath -Raw | ConvertFrom-Json
        $disable = [bool]$saved.DisableRealtimeMonitoring
    }
    if (-not $PSCmdlet.ShouldProcess('Microsoft Defender', "Set DisableRealtimeMonitoring = $disable")) { return }

    Set-MpPreference -DisableRealtimeMonitoring $disable
    $enabled = $false
    foreach ($attempt in 1..10) {
        $enabled = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
        if ($enabled -ne $disable) { break }
        Start-Sleep -Seconds 1
    }
    if ($enabled -eq $disable) {
        throw "Revert failed: real-time protection enabled = $enabled after restoring DisableRealtimeMonitoring = $disable."
    }
    Remove-Item -Path $StatePath -ErrorAction SilentlyContinue
    Write-LabLog "Real-time protection restored (enabled = $enabled)"
    [pscustomobject]@{ Technique = 'KP-DECEIVE-RTP'; Reverted = $true; RealTimeProtectionEnabled = $enabled }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveRtpRevert -StatePath $StatePath
}
