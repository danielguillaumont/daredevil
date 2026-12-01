<#
.SYNOPSIS
    Reverts KP-DECEIVE-TAMPER: makes sure Defender real-time protection is on.

.DESCRIPTION
    Normally there is nothing to undo, because Tamper Protection blocked the change. If
    real-time protection is off anyway, this script turns it back on and verifies it. Throws
    if it stays off, so Kingpin falls back to the Hyper-V checkpoint.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpDeceiveTamperRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-LabHost
    $enabled = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
    if (-not $enabled) {
        if (-not $PSCmdlet.ShouldProcess('Microsoft Defender', 'Re-enable real-time protection')) { return }
        Set-MpPreference -DisableRealtimeMonitoring $false
        foreach ($attempt in 1..10) {
            $enabled = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
            if ($enabled) { break }
            Start-Sleep -Seconds 1
        }
        if (-not $enabled) { throw 'Revert failed: real-time protection is still off.' }
    }
    Write-LabLog 'Real-time protection is on'
    [pscustomobject]@{ Technique = 'KP-DECEIVE-TAMPER'; Reverted = $true; RealTimeProtectionEnabled = $enabled }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveTamperRevert
}
