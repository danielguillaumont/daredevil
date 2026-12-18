<#
.SYNOPSIS
    Turns on the Windows audit subcategories Daredevil's detections read.

.DESCRIPTION
    Lab VMs only. Saves the current policy to a backup CSV first (restore with
    `auditpol /restore /file:<backup>`). In a domain, configure the same subcategories through
    the "Advanced Audit Policy Configuration" GPO instead.

      Audit Policy Change            success, failure   DD-010 (4719)
      Other Policy Change Events     success            DD-003 (5447, per Microsoft Learn)
      Filtering Platform Policy Change success           DD-003 context (5441, VERIFY-IN-LAB)
      Security State Change          success            boot / shutdown context
      Security System Extension      success            DD-008 context (4697)
      Other System Events            success, failure   context
      Logon                          success, failure   triage

.PARAMETER BackupPath
    Where to save the current policy before changing it.

.EXAMPLE
    .\Set-LabAuditPolicy.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param([string] $BackupPath = (Join-Path $env:ProgramData 'Daredevil\auditpol-backup.csv'))

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

$script:Subcategories = @(
    @{ Name = 'Audit Policy Change'; Success = $true; Failure = $true }
    @{ Name = 'Other Policy Change Events'; Success = $true; Failure = $false }
    @{ Name = 'Filtering Platform Policy Change'; Success = $true; Failure = $false }
    @{ Name = 'Security State Change'; Success = $true; Failure = $false }
    @{ Name = 'Security System Extension'; Success = $true; Failure = $false }
    @{ Name = 'Other System Events'; Success = $true; Failure = $true }
    @{ Name = 'Logon'; Success = $true; Failure = $true }
)

function Set-DaredevilAuditPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $BackupPath)
    Assert-LabHost
    $folder = Split-Path -Parent $BackupPath
    if (Test-Path $BackupPath) {
        # auditpol will not overwrite a backup, and the first one holds the pre-lab policy.
        Write-LabLog "Keeping the existing audit policy backup at $BackupPath"
    }
    elseif ($PSCmdlet.ShouldProcess($BackupPath, 'Back up current audit policy')) {
        if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
        Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @('/backup', "/file:$BackupPath") | Out-Null
    }
    foreach ($sub in $script:Subcategories) {
        $success = if ($sub.Success) { 'enable' } else { 'disable' }
        $failure = if ($sub.Failure) { 'enable' } else { 'disable' }
        if ($PSCmdlet.ShouldProcess($sub.Name, "success:$success failure:$failure")) {
            Invoke-LabNative -FilePath 'auditpol.exe' -ArgumentList @(
                '/set', "/subcategory:$($sub.Name)", "/success:$success", "/failure:$failure"
            ) | Out-Null
            Write-LabLog "Audit '$($sub.Name)': success $success, failure $failure"
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Set-DaredevilAuditPolicy -BackupPath $BackupPath
}
