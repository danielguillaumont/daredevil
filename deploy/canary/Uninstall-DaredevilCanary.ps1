<#
.SYNOPSIS
    Removes the Daredevil canary task and its script.

.DESCRIPTION
    Unregisters \Daredevil\Daredevil Canary and deletes the canary folder. Expect DD-027 to stay
    quiet afterwards: no beats is not a missed beat.

.PARAMETER InstallPath
    The folder Install-DaredevilCanary.ps1 used.

.EXAMPLE
    .\Uninstall-DaredevilCanary.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $InstallPath = (Join-Path $env:ProgramData 'Daredevil\canary')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:CanaryTaskName = 'Daredevil Canary'
$script:CanaryTaskPath = '\Daredevil\'

function Uninstall-DaredevilCanary {
    <#
    .SYNOPSIS
        Unregisters the canary task (if present) and removes the canary folder.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $InstallPath
    )
    $task = Get-ScheduledTask -TaskName $script:CanaryTaskName -TaskPath $script:CanaryTaskPath `
        -ErrorAction SilentlyContinue
    if ($task -and $PSCmdlet.ShouldProcess("$script:CanaryTaskPath$script:CanaryTaskName", 'Unregister')) {
        Unregister-ScheduledTask -TaskName $script:CanaryTaskName -TaskPath $script:CanaryTaskPath -Confirm:$false
    }
    if ((Test-Path $InstallPath) -and $PSCmdlet.ShouldProcess($InstallPath, 'Remove folder')) {
        Remove-Item -Path $InstallPath -Recurse -Force
    }
    [pscustomobject]@{ Removed = [bool]$task; Folder = $InstallPath }
}

if ($MyInvocation.InvocationName -ne '.') {
    Uninstall-DaredevilCanary -InstallPath $InstallPath
}
