<#
.SYNOPSIS
    KP-DECEIVE-EXCLUSION: adds a Defender exclusion for an empty lab folder.

.DESCRIPTION
    Emulates an intruder carving a blind spot into Microsoft Defender Antivirus (T1685, T1112)
    with the built-in Add-MpPreference cmdlet. The excluded folder is a new, empty folder
    under C:\DaredevilLab, so nothing real is left unscanned. Expected telemetry: Defender
    Operational 5007 under Exclusions\Paths (DD-020).

.PARAMETER Path
    The folder to exclude. Must be under C:\DaredevilLab.

.EXAMPLE
    .\emulate.ps1 -WhatIf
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

function Invoke-KpDeceiveExclusion {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidatePattern('^C:\\DaredevilLab\\')][string] $Path)
    Assert-LabHost
    if (-not $PSCmdlet.ShouldProcess($Path, 'Add Defender exclusion')) { return }
    if (-not (Test-Path $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    Add-MpPreference -ExclusionPath $Path
    Write-LabLog "Defender exclusion added for $Path (expect Defender 5007, DD-020)"
    [pscustomobject]@{ Technique = 'KP-DECEIVE-EXCLUSION'; Applied = $true; Path = $Path }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveExclusion -Path $Path
}
