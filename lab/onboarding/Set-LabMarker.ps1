<#
.SYNOPSIS
    Marks this machine as a Daredevil lab host (HKLM\SOFTWARE\Daredevil\LabMarker = 'daredevil-lab').

.DESCRIPTION
    Kingpin refuses to emulate anything on a host without this marker, and every lab script
    re-checks it locally. Run once on each lab VM after it is built. Refuses to run on any
    machine whose name does not match the lab naming pattern.

.PARAMETER Remove
    Remove the marker (when decommissioning a lab VM).

.EXAMPLE
    .\Set-LabMarker.ps1 -WhatIf
.EXAMPLE
    .\Set-LabMarker.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch] $Remove)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function Set-DaredevilLabMarker {
    [CmdletBinding(SupportsShouldProcess)]
    param([switch] $Remove)
    Assert-LabHost -SkipMarker
    $path = 'HKLM:\SOFTWARE\Daredevil'
    if ($Remove) {
        if ($PSCmdlet.ShouldProcess($path, 'Remove lab marker')) {
            Remove-ItemProperty -Path $path -Name 'LabMarker' -ErrorAction SilentlyContinue
        }
        return
    }
    if ($PSCmdlet.ShouldProcess($path, "Set LabMarker = 'daredevil-lab'")) {
        if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
        New-ItemProperty -Path $path -Name 'LabMarker' -PropertyType String -Value 'daredevil-lab' -Force | Out-Null
        Write-LabLog "Lab marker set on $env:COMPUTERNAME"
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Set-DaredevilLabMarker -Remove:$Remove
}
