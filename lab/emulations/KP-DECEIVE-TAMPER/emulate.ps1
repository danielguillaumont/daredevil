<#
.SYNOPSIS
    KP-DECEIVE-TAMPER: tries to turn off Defender real-time protection while Tamper Protection
    is on, on a Daredevil lab VM.

.DESCRIPTION
    Emulates a blocked T1562.001 attempt with the built-in Set-MpPreference cmdlet. With Tamper
    Protection on, Defender refuses the change and logs Defender Operational 5013 (and MDE a
    TamperingAttempt), which DD-006 alerts on. Real-time protection stays on.

    Refuses to start when Tamper Protection is off, because then the change would succeed (that
    is KP-DECEIVE-RTP). Refuses to run anywhere but a marked lab host.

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

function Invoke-KpDeceiveTamper {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-LabHost
    $status = Get-MpComputerStatus
    if (-not [bool]$status.IsTamperProtected) {
        throw 'Tamper Protection is off on this lab VM: the change would succeed. Turn it on, or run KP-DECEIVE-RTP instead.'
    }
    if (-not $PSCmdlet.ShouldProcess('Microsoft Defender', 'Attempt to disable real-time protection (expected to be blocked)')) { return }

    Set-MpPreference -DisableRealtimeMonitoring $true
    $enabled = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled
    if ($enabled) {
        Write-LabLog 'Tamper Protection blocked the change (expect Defender 5013 and TamperingAttempt, DD-006)'
    } else {
        Write-Warning 'Real-time protection went off despite Tamper Protection: run revert.ps1 now.'
    }
    [pscustomobject]@{ Technique = 'KP-DECEIVE-TAMPER'; Blocked = $enabled }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveTamper
}
