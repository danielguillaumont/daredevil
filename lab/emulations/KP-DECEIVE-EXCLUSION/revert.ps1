<#
.SYNOPSIS
    Reverts KP-DECEIVE-EXCLUSION: removes the Defender exclusion and the lab folder.

.DESCRIPTION
    Removes the exclusion with Remove-MpPreference and checks Get-MpPreference. Throws if the
    exclusion is still listed, so Kingpin marks the run as not reverted and falls back to the
    Hyper-V checkpoint.

.PARAMETER Path
    The folder that emulate.ps1 excluded.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^C:\\DaredevilLab\\')]
    [string] $Path = 'C:\DaredevilLab\excluded'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpDeceiveExclusionRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidatePattern('^C:\\DaredevilLab\\')][string] $Path)
    Assert-LabHost
    if (-not $PSCmdlet.ShouldProcess($Path, 'Remove Defender exclusion')) { return }
    Remove-MpPreference -ExclusionPath $Path
    $still = @((Get-MpPreference).ExclusionPath) -contains $Path
    if ($still) { throw "Revert failed: $Path is still a Defender exclusion." }
    if (Test-Path $Path) { Remove-Item -Path $Path -Recurse -Force }
    Write-LabLog "Defender exclusion for $Path removed"
    [pscustomobject]@{ Technique = 'KP-DECEIVE-EXCLUSION'; Reverted = $true; Path = $Path }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveExclusionRevert -Path $Path
}
