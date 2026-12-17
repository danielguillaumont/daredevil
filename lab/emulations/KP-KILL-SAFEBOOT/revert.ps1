<#
.SYNOPSIS
    Reverts KP-KILL-SAFEBOOT: deletes the safeboot value from the current boot entry.

.DESCRIPTION
    Runs `bcdedit /deletevalue {current} safeboot` when the value is set, then checks
    `bcdedit /enum {current}`. Throws if safeboot is still there.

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

function Test-KpSafeBootSetRevert {
    [CmdletBinding()]
    param()
    $enum = @(Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/enum', '{current}')) -join "`n"
    return $enum -match '(?m)^\s*safeboot\s'
}

function Invoke-KpKillSafeBootRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-LabHost
    if (-not $PSCmdlet.ShouldProcess('{current}', 'bcdedit /deletevalue safeboot')) { return }
    if (Test-KpSafeBootSetRevert) {
        Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/deletevalue', '{current}', 'safeboot') |
            Out-Null
    }
    if (Test-KpSafeBootSetRevert) { throw 'Revert failed: safeboot is still set.' }
    Write-LabLog 'safeboot removed from the current boot entry'
    [pscustomobject]@{ Technique = 'KP-KILL-SAFEBOOT'; Reverted = $true }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillSafeBootRevert
}
