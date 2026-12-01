<#
.SYNOPSIS
    Installs Sysmon with Daredevil's lab configuration, or updates the configuration.

.DESCRIPTION
    Lab VMs only. Expects Sysmon64.exe from Microsoft Sysinternals
    (https://learn.microsoft.com/sysinternals/downloads/sysmon) in -SysmonPath; this script
    does not download anything. If Sysmon is already installed, the configuration is updated
    in place (`-c`), which also writes Sysmon event 16.

.PARAMETER SysmonPath
    Folder containing Sysmon64.exe.

.PARAMETER ConfigPath
    Sysmon configuration to apply (defaults to sysmon-config.xml next to this script).

.EXAMPLE
    .\Install-LabSysmon.ps1 -SysmonPath C:\Tools\Sysmon -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string] $SysmonPath,
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'sysmon-config.xml')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function Install-DaredevilSysmon {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $SysmonPath,
        [Parameter(Mandatory)][string] $ConfigPath
    )
    Assert-LabHost
    $exe = Join-Path $SysmonPath 'Sysmon64.exe'
    if (-not (Test-Path $exe)) { throw "Sysmon64.exe not found in $SysmonPath" }
    if (-not (Test-Path $ConfigPath)) { throw "Sysmon config not found: $ConfigPath" }
    $installed = $null -ne (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue)
    if ($installed) {
        if ($PSCmdlet.ShouldProcess('Sysmon64', "Update configuration from $ConfigPath")) {
            Invoke-LabNative -FilePath $exe -ArgumentList @('-c', $ConfigPath) | Out-Null
            Write-LabLog 'Sysmon configuration updated'
        }
    } elseif ($PSCmdlet.ShouldProcess('Sysmon64', "Install with $ConfigPath")) {
        Invoke-LabNative -FilePath $exe -ArgumentList @('-accepteula', '-i', $ConfigPath) | Out-Null
        Write-LabLog 'Sysmon installed'
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Install-DaredevilSysmon -SysmonPath $SysmonPath -ConfigPath $ConfigPath
}
