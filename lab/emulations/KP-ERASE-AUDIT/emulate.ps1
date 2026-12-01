<#
.SYNOPSIS
    KP-ERASE-AUDIT: removes success auditing for Logon on a Daredevil lab VM.

.DESCRIPTION
    Emulates T1562.002 with the built-in auditpol.exe. The full audit policy is backed up first
    (auditpol /backup), then success auditing is removed from one subcategory (Logon by
    default, addressed by GUID so it works on any display language). Expected telemetry:
    Security 4719 with AuditPolicyChanges "Success removed" (%%8448), which DD-010 alerts on.

    Refuses to run when a backup from an earlier, unreverted run exists (it would back up the
    weakened policy over the good one). Refuses to run anywhere but a marked lab host.

.PARAMETER Subcategory
    Audit subcategory GUID. Default: Logon.

.PARAMETER BackupPath
    Where auditpol writes the policy backup for revert.ps1.

.EXAMPLE
    .\emulate.ps1 -WhatIf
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

function Invoke-KpEraseAudit {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidatePattern('^\{[0-9A-Fa-f-]{36}\}$')][string] $Subcategory,
        [Parameter(Mandatory)][string] $BackupPath
    )
    Assert-LabHost
    if (Test-Path $BackupPath) {
        throw "A backup from an earlier run exists ($BackupPath): run revert.ps1 first."
    }
    if (-not $PSCmdlet.ShouldProcess($Subcategory, 'Back up the audit policy, then remove success auditing')) { return }

    $folder = Split-Path -Parent $BackupPath
    if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @('/backup', "/file:$BackupPath") | Out-Null
    Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @('/set', "/subcategory:$Subcategory", '/success:disable') | Out-Null
    Write-LabLog "Success auditing removed for $Subcategory (expect Security 4719 %%8448, DD-010)"
    [pscustomobject]@{ Technique = 'KP-ERASE-AUDIT'; Subcategory = $Subcategory; Backup = $BackupPath }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseAudit -Subcategory $Subcategory -BackupPath $BackupPath
}
