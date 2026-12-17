<#
.SYNOPSIS
    Reverts KP-DECEIVE-TAG: restores the Defender device tag registry value.

.DESCRIPTION
    Restores the DeviceTagging Group value saved by emulate.ps1, or removes the value when
    there was none, verifies the result and removes the state file. Throws if the control tag
    is still there, so Kingpin marks the run as not reverted and falls back to the Hyper-V
    checkpoint.

.PARAMETER StatePath
    State file written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-DECEIVE-TAG.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

$script:TaggingKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\DeviceTagging'

function Invoke-KpDeceiveTagRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $StatePath)
    Assert-LabHost
    $previous = $null
    if (Test-Path $StatePath) {
        $saved = Get-Content -Path $StatePath -Raw | ConvertFrom-Json
        $previous = $saved.Group
    }
    if (-not $PSCmdlet.ShouldProcess($script:TaggingKey, "Restore Group = $previous")) { return }

    if ([string]::IsNullOrEmpty($previous)) {
        Remove-ItemProperty -Path $script:TaggingKey -Name 'Group' -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $script:TaggingKey -Name 'Group' -Value $previous
    }
    $now = $null
    $item = Get-ItemProperty -Path $script:TaggingKey -Name 'Group' -ErrorAction SilentlyContinue
    if ($item) { $now = [string]$item.Group }
    if ($now -match 'daredevil-ignore') {
        throw "Revert failed: DeviceTagging Group is still '$now'."
    }
    Remove-Item -Path $StatePath -ErrorAction SilentlyContinue
    Write-LabLog "Device tag restored ('$now')"
    [pscustomobject]@{ Technique = 'KP-DECEIVE-TAG'; Reverted = $true; Group = $now }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveTagRevert -StatePath $StatePath
}
