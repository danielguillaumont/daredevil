<#
.SYNOPSIS
    Reverts KP-ERASE-ETW: re-enables the event channel.

.DESCRIPTION
    Runs `wevtutil sl <channel> /e:true` and verifies `wevtutil gl` reports enabled true. Throws
    if it doesn't, so Kingpin falls back to the Hyper-V checkpoint. Events that would have been
    written while the channel was off are gone; that blind spot is the point of the emulation.

.PARAMETER Channel
    The channel emulate.ps1 disabled.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Windows Defender/Operational',
        'Microsoft-Windows-TaskScheduler/Operational')]
    [string] $Channel = 'Microsoft-Windows-PowerShell/Operational'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Test-KpChannelOn {
    <#
    .SYNOPSIS
        True when `wevtutil gl` reports the channel as enabled.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string] $Channel)
    $config = @(Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('gl', $Channel)) -join "`n"
    return $config -match '(?im)^\s*enabled:\s*true\s*$'
}

function Invoke-KpEraseEtwRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $Channel)
    Assert-LabHost
    if (Test-KpChannelOn -Channel $Channel) {
        Write-LabLog "$Channel is already enabled: nothing to revert"
        return [pscustomobject]@{ Technique = 'KP-ERASE-ETW'; Channel = $Channel; Reverted = $true }
    }
    if (-not $PSCmdlet.ShouldProcess($Channel, 'Re-enable the event channel')) { return }
    Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('sl', $Channel, '/e:true') | Out-Null
    if (-not (Test-KpChannelOn -Channel $Channel)) { throw "Revert failed: $Channel is still disabled." }
    Write-LabLog "$Channel re-enabled"
    [pscustomobject]@{ Technique = 'KP-ERASE-ETW'; Channel = $Channel; Reverted = $true }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseEtwRevert -Channel $Channel
}
