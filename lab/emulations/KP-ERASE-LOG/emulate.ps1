<#
.SYNOPSIS
    KP-ERASE-LOG: clears the Security and System event logs on a Daredevil lab VM.

.DESCRIPTION
    Emulates T1070.001 with the built-in wevtutil. Each log is backed up and cleared in one
    step (`wevtutil cl <log> /bu:<file>`), so nothing is lost: the .evtx backups stay under
    -BackupRoot. Expected telemetry: Security 1102 (the Security log was cleared) and
    System 104 (another log was cleared), which DD-009 alerts on.

    Only Security, System and Application may be cleared. Refuses to run anywhere but a
    marked lab host.

.PARAMETER LogName
    Logs to clear. Defaults to Security and System.

.PARAMETER BackupRoot
    Folder for the pre-clear .evtx backups and the state file used by revert.ps1.

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Security', 'System', 'Application')]
    [string[]] $LogName = @('Security', 'System'),
    [string] $BackupRoot = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-ERASE-LOG')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpEraseLog {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Security', 'System', 'Application')]
        [string[]] $LogName,
        [Parameter(Mandatory)][string] $BackupRoot
    )
    Assert-LabHost
    if (-not (Test-Path $BackupRoot)) {
        if ($PSCmdlet.ShouldProcess($BackupRoot, 'Create backup folder')) {
            New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
        }
    }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $backups = [ordered]@{}
    foreach ($log in $LogName) {
        $backup = Join-Path $BackupRoot "$log-$stamp.evtx"
        if ($PSCmdlet.ShouldProcess($log, "Back up to $backup and clear")) {
            Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('cl', $log, "/bu:$backup") | Out-Null
            $backups[$log] = $backup
            Write-LabLog "Cleared $log (backup $backup)"
        }
    }
    if ($backups.Count -gt 0) {
        $state = [ordered]@{ technique = 'KP-ERASE-LOG'; clearedAt = $stamp; backups = $backups }
        $state | ConvertTo-Json | Set-Content -Path (Join-Path $BackupRoot 'state.json') -Encoding utf8
    }
    [pscustomobject]@{ Technique = 'KP-ERASE-LOG'; Cleared = @($backups.Keys); Backups = @($backups.Values) }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseLog -LogName $LogName -BackupRoot $BackupRoot
}
