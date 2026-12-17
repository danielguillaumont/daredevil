<#
.SYNOPSIS
    Installs the Daredevil canary as a scheduled task that runs every -IntervalMinutes as SYSTEM.

.DESCRIPTION
    Copies Invoke-DaredevilCanary.ps1 to -InstallPath and registers the task
    \Daredevil\Daredevil Canary. Deploy it with Group Policy or Intune as a startup script, or
    run it once per host. Run Uninstall-DaredevilCanary.ps1 to remove both.

    The task needs Sysmon (event 1) or process creation auditing with command lines (4688) on
    the host as a witness; without one, DD-027 has nothing to compare the EDR with.

.PARAMETER InstallPath
    Folder for the canary script. Keep it writable by administrators only.

.PARAMETER Marker
    The marker DD-027 looks for (contradictions.canary_marker).

.PARAMETER IntervalMinutes
    Repetition interval (contradictions.canary_interval_minutes).

.EXAMPLE
    .\Install-DaredevilCanary.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $InstallPath = (Join-Path $env:ProgramData 'Daredevil\canary'),
    [ValidatePattern('^[A-Z][A-Z0-9]{3,15}$')]
    [string] $Marker = 'DDCANARY',
    [ValidateRange(5, 1440)]
    [int] $IntervalMinutes = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:CanaryTaskName = 'Daredevil Canary'
$script:CanaryTaskPath = '\Daredevil\'

function Install-DaredevilCanary {
    <#
    .SYNOPSIS
        Copies the canary script and registers (or replaces) its scheduled task.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $InstallPath,
        [Parameter(Mandatory)][string] $Marker,
        [Parameter(Mandatory)][int] $IntervalMinutes,
        [string] $Source = (Join-Path $PSScriptRoot 'Invoke-DaredevilCanary.ps1')
    )
    if (-not $PSCmdlet.ShouldProcess("$script:CanaryTaskPath$script:CanaryTaskName", 'Register canary task')) {
        return
    }
    if (-not (Test-Path $InstallPath)) { New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null }
    $target = Join-Path $InstallPath 'Invoke-DaredevilCanary.ps1'
    Copy-Item -Path $Source -Destination $target -Force

    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -File "{0}" -Marker {1} -IntervalMinutes {2}' -f $target, $Marker, $IntervalMinutes
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date `
        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $script:CanaryTaskName -TaskPath $script:CanaryTaskPath `
        -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
        -Description 'Daredevil canary: a marked no-op process start every sense must report (DD-027).' `
        -Force | Out-Null
    [pscustomobject]@{ Installed = $true; Script = $target; IntervalMinutes = $IntervalMinutes }
}

if ($MyInvocation.InvocationName -ne '.') {
    Install-DaredevilCanary -InstallPath $InstallPath -Marker $Marker -IntervalMinutes $IntervalMinutes
}
