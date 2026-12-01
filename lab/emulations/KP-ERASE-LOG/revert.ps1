<#
.SYNOPSIS
    Reverts KP-ERASE-LOG: makes sure the cleared logs are enabled and recording, and keeps the
    pre-clear backups.

.DESCRIPTION
    A cleared event log cannot be re-filled in place, so revert does what can be done on the
    host: it confirms each cleared log is enabled (re-enabling it if needed) and that the .evtx
    backup written by emulate.ps1 exists, for reading with Get-WinEvent -Path or Event Viewer.
    Kingpin's run loop then restores the Hyper-V checkpoint, which brings back the original
    log contents (BUILD_PLAN 7.2 step 5). Throws if a log cannot be confirmed enabled.

.PARAMETER BackupRoot
    Folder used by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $BackupRoot = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-ERASE-LOG')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Test-LabLogEnabled {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string] $LogName)
    $config = Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('gl', $LogName) -WhatIf:$false
    return [bool](@($config) -match '^\s*enabled:\s*true\s*$')
}

function Invoke-KpEraseLogRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $BackupRoot)
    Assert-LabHost
    $statePath = Join-Path $BackupRoot 'state.json'
    $logs = @('Security', 'System')
    $backups = @{}
    if (Test-Path $statePath) {
        $state = Get-Content -Path $statePath -Raw | ConvertFrom-Json
        $logs = @($state.backups.PSObject.Properties.Name)
        foreach ($property in $state.backups.PSObject.Properties) { $backups[$property.Name] = $property.Value }
    }
    foreach ($log in $logs) {
        if (-not (Test-LabLogEnabled -LogName $log)) {
            if ($PSCmdlet.ShouldProcess($log, 'Re-enable event log')) {
                Invoke-LabNative -FilePath 'wevtutil.exe' -ArgumentList @('sl', $log, '/e:true') | Out-Null
            }
            if (-not $WhatIfPreference -and -not (Test-LabLogEnabled -LogName $log)) {
                throw "Revert failed: event log $log is not enabled."
            }
        }
        if ($backups.ContainsKey($log) -and -not (Test-Path $backups[$log])) {
            Write-Warning "Backup for $log not found at $($backups[$log])."
        }
    }
    Write-LabLog "Logs enabled and recording: $($logs -join ', '). Restore the checkpoint for the original contents."
    [pscustomobject]@{ Technique = 'KP-ERASE-LOG'; Reverted = $true; Logs = $logs; Backups = @($backups.Values) }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseLogRevert -BackupRoot $BackupRoot
}
