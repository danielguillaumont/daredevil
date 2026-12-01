<#
.SYNOPSIS
    Reverts KP-SILENCE-WFP: removes the Windows Firewall rules it added.

.DESCRIPTION
    Removes every rule in the Kingpin rule group and verifies that none is left. Throws if any
    rule survives, so Kingpin marks the run as not reverted and falls back to the Hyper-V
    checkpoint.

.PARAMETER Group
    Firewall rule group used by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $Group = 'Daredevil Kingpin KP-SILENCE-WFP'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpSilenceWfpRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $Group)
    Assert-LabHost
    if (-not $PSCmdlet.ShouldProcess($Group, 'Remove Windows Firewall rules')) { return }

    $rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) {
        Remove-NetFirewallRule -Group $Group
    }
    $left = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        throw "Revert failed: $($left.Count) rule(s) still in firewall group '$Group'."
    }
    Write-LabLog "Removed $($rules.Count) firewall rule(s) from '$Group'"
    [pscustomobject]@{ Technique = 'KP-SILENCE-WFP'; Reverted = $true; Removed = $rules.Count }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpSilenceWfpRevert -Group $Group
}
