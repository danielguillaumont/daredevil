<#
.SYNOPSIS
    Reverts KP-ERASE-CMDLINE: restores ProcessCreationIncludeCmdLine_Enabled.

.DESCRIPTION
    Restores the value saved by emulate.ps1, or removes it when there was none, then checks
    it. Throws if the value is still 0, so Kingpin marks the run as not reverted and falls back
    to the Hyper-V checkpoint.

.PARAMETER StatePath
    State file written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $StatePath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-ERASE-CMDLINE.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

$script:AuditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$script:ValueName = 'ProcessCreationIncludeCmdLine_Enabled'

function Invoke-KpEraseCmdlineRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $StatePath)
    Assert-LabHost
    $previous = $null
    if (Test-Path $StatePath) {
        $previous = (Get-Content -Path $StatePath -Raw | ConvertFrom-Json).value
    }
    if (-not $PSCmdlet.ShouldProcess($script:AuditKey, "Restore $($script:ValueName) = $previous")) { return }
    if ($null -eq $previous) {
        Remove-ItemProperty -Path $script:AuditKey -Name $script:ValueName -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $script:AuditKey -Name $script:ValueName -Value ([int]$previous) -Type DWord
    }
    $item = Get-ItemProperty -Path $script:AuditKey -Name $script:ValueName -ErrorAction SilentlyContinue
    $now = if ($item) { [int]$item.$($script:ValueName) } else { $null }
    if ($null -eq $previous -and $null -ne $now) { throw "Revert failed: $($script:ValueName) is still $now." }
    if ($null -ne $previous -and $now -ne [int]$previous) { throw "Revert failed: $($script:ValueName) is $now." }
    Remove-Item -Path $StatePath -ErrorAction SilentlyContinue
    Write-LabLog "Command-line logging restored ($now)"
    [pscustomobject]@{ Technique = 'KP-ERASE-CMDLINE'; Reverted = $true; Value = $now }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseCmdlineRevert -StatePath $StatePath
}
