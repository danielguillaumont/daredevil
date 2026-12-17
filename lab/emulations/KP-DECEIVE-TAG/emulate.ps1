<#
.SYNOPSIS
    KP-DECEIVE-TAG: sets the Defender device tag of a Daredevil lab VM to daredevil-ignore.

.DESCRIPTION
    Emulates an intruder exempting a host from Daredevil by tagging the device from the device
    itself (T1685, T1112), with the built-in registry cmdlets. Expected telemetry:
    DeviceRegistryEvents RegistryValueSet on the DeviceTagging key (DD-014), then the tag in
    DeviceInfo.

    The previous value is saved to -StatePath first so revert.ps1 restores exactly what was
    there. Refuses to run anywhere but a marked lab host.

.PARAMETER StatePath
    Where to save the pre-change value for revert.ps1.

.PARAMETER Tag
    The tag to write. Only Daredevil control tags are allowed.

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-DECEIVE-TAG.json'),
    [ValidateSet('daredevil-ignore')]
    [string] $Tag = 'daredevil-ignore'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

$script:TaggingKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\DeviceTagging'

function Invoke-KpDeceiveTag {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $StatePath,
        [Parameter(Mandatory)][string] $Tag
    )
    Assert-LabHost
    $before = $null
    if (Test-Path $script:TaggingKey) {
        $item = Get-ItemProperty -Path $script:TaggingKey -Name 'Group' -ErrorAction SilentlyContinue
        if ($item) { $before = [string]$item.Group }
    }
    if (-not $PSCmdlet.ShouldProcess($script:TaggingKey, "Set Group = $Tag")) { return }

    $folder = Split-Path -Parent $StatePath
    if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    $state = [ordered]@{
        technique = 'KP-DECEIVE-TAG'
        Group     = $before
        savedAt   = (Get-Date).ToUniversalTime().ToString('o')
    }
    $state | ConvertTo-Json | Set-Content -Path $StatePath -Encoding utf8

    if (-not (Test-Path $script:TaggingKey)) { New-Item -Path $script:TaggingKey -Force | Out-Null }
    Set-ItemProperty -Path $script:TaggingKey -Name 'Group' -Value $Tag
    Write-LabLog "Device tag set to $Tag (expect DeviceRegistryEvents on DeviceTagging, DD-014)"
    [pscustomobject]@{ Technique = 'KP-DECEIVE-TAG'; Applied = $true; Previous = $before }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveTag -StatePath $StatePath -Tag $Tag
}
