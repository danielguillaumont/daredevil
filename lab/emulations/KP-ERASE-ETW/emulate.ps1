<#
.SYNOPSIS
    KP-ERASE-ETW: disables one event channel on a Daredevil lab VM.

.DESCRIPTION
    Emulates T1685.001 with the built-in wevtutil.exe: `wevtutil sl <channel> /e:false`. The
    channel stops recording, with no event saying so, while every other channel keeps logging.
    DD-012 alerts once the channel has been below its baseline for two 15-minute windows.

    Reads the channel state first (wevtutil gl) and refuses if it is already disabled, so revert
    never turns on a channel that was off before. Refuses to run anywhere but a marked lab host.

.PARAMETER Channel
    The channel to disable. Default: PowerShell Operational.

.EXAMPLE
    .\emulate.ps1 -WhatIf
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

function Test-KpChannelEnabled {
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

function Invoke-KpEraseEtw {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $Channel)
    Assert-LabHost
    if (-not (Test-KpChannelEnabled -Channel $Channel)) {
        throw "$Channel is already disabled: nothing to emulate (and revert would wrongly enable it)."
    }
    if (-not $PSCmdlet.ShouldProcess($Channel, 'Disable the event channel')) { return }
    Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('sl', $Channel, '/e:false') | Out-Null
    $disabled = -not (Test-KpChannelEnabled -Channel $Channel)
    Write-LabLog "$Channel disabled=$disabled (expect the channel to go quiet: DD-012 after two windows)"
    [pscustomobject]@{ Technique = 'KP-ERASE-ETW'; Channel = $Channel; Disabled = $disabled }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseEtw -Channel $Channel
}
