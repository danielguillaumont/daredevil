<#
.SYNOPSIS
    Reverts KP-ERASE-AUDIT: restores the audit policy from the backup.

.DESCRIPTION
    Restores the policy saved by emulate.ps1 (auditpol /restore), then checks that the
    subcategory's inclusion setting matches the backup again ("No Auditing" when the backup has
    no row for it). Removes the backup only after a successful check. Throws otherwise, so
    Kingpin falls back to the Hyper-V checkpoint.

.PARAMETER Subcategory
    Audit subcategory GUID changed by emulate.ps1.

.PARAMETER BackupPath
    Backup written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^\{[0-9A-Fa-f-]{36}\}$')]
    [string] $Subcategory = '{0CCE9215-69AE-11D9-BED3-505054503030}',
    [string] $BackupPath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-ERASE-AUDIT.csv')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Get-KpAuditSetting {
    <#
    .SYNOPSIS
        Inclusion setting of one subcategory from auditpol CSV lines ('' if absent).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()][string[]] $CsvLine,
        [Parameter(Mandatory)][string] $Subcategory
    )
    # VERIFY-IN-LAB: auditpol CSV column names ("Subcategory GUID", "Inclusion Setting").
    $rows = @($CsvLine | Where-Object { $_ } | ConvertFrom-Csv)
    $row = $rows | Where-Object { $_.'Subcategory GUID' -eq $Subcategory } | Select-Object -First 1
    if ($null -eq $row) { return '' }
    return [string]$row.'Inclusion Setting'
}

function Invoke-KpEraseAuditRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidatePattern('^\{[0-9A-Fa-f-]{36}\}$')][string] $Subcategory,
        [Parameter(Mandatory)][string] $BackupPath
    )
    Assert-LabHost
    if (-not (Test-Path $BackupPath)) {
        throw "No backup at ${BackupPath}: restore the Hyper-V checkpoint (or re-run lab/onboarding/Set-LabAuditPolicy.ps1)."
    }
    if (-not $PSCmdlet.ShouldProcess($BackupPath, 'Restore the audit policy')) { return }

    Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @('/restore', "/file:$BackupPath") | Out-Null
    $expected = Get-KpAuditSetting -CsvLine @(Get-Content -Path $BackupPath) -Subcategory $Subcategory
    if (-not $expected) { $expected = 'No Auditing' }
    $now = @(Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @('/get', "/subcategory:$Subcategory", '/r'))
    $actual = Get-KpAuditSetting -CsvLine ([string[]]$now) -Subcategory $Subcategory
    if ($actual -ne $expected) {
        throw "Revert failed: $Subcategory is '$actual', expected '$expected'."
    }
    Remove-Item -Path $BackupPath -ErrorAction SilentlyContinue
    Write-LabLog "Audit policy restored ($Subcategory = $actual)"
    [pscustomobject]@{ Technique = 'KP-ERASE-AUDIT'; Reverted = $true; Setting = $actual }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseAuditRevert -Subcategory $Subcategory -BackupPath $BackupPath
}
