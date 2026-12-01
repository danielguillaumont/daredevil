<#
.SYNOPSIS
    Reverts KP-ERASE-SYSMON: re-applies the approved lab Sysmon configuration.

.DESCRIPTION
    Loads lab/onboarding/sysmon-config.xml again (sysmon -c), then waits for a Sysmon 16 event
    whose message carries that file's SHA256. Throws if it does not appear within the timeout,
    so Kingpin falls back to the Hyper-V checkpoint.

.PARAMETER ConfigPath
    The approved configuration.

.PARAMETER SysmonExe
    Sysmon executable.

.PARAMETER TimeoutSeconds
    How long to wait for the confirming Sysmon 16 event.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $ConfigPath = (Join-Path $PSScriptRoot '..\..\onboarding\sysmon-config.xml'),
    [string] $SysmonExe = 'Sysmon64.exe',
    [int] $TimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpEraseSysmonRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $ConfigPath,
        [Parameter(Mandatory)][string] $SysmonExe,
        [int] $TimeoutSeconds = 30
    )
    Assert-LabHost
    if (-not (Test-Path $ConfigPath)) { throw "Approved configuration not found: $ConfigPath" }
    if (-not $PSCmdlet.ShouldProcess($SysmonExe, "Re-apply configuration $ConfigPath")) { return }

    $hash = (Get-FileHash -Path $ConfigPath -Algorithm SHA256).Hash
    Invoke-LabNative -FilePath $SysmonExe -ArgumentList @('-c', $ConfigPath) | Out-Null
    # VERIFY-IN-LAB: Sysmon 16 hashes the file as given, and the message shows "SHA256=<hash>".
    $confirmed = $false
    foreach ($attempt in 1..$TimeoutSeconds) {
        $latest = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 16 } -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($latest -and ([string]$latest.Message) -match [regex]::Escape($hash)) {
            $confirmed = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $confirmed) {
        throw "Revert failed: no Sysmon 16 with the approved configuration hash ($hash)."
    }
    Write-LabLog 'Approved Sysmon configuration re-applied'
    [pscustomobject]@{ Technique = 'KP-ERASE-SYSMON'; Reverted = $true; Sha256 = $hash }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpEraseSysmonRevert -ConfigPath $ConfigPath -SysmonExe $SysmonExe -TimeoutSeconds $TimeoutSeconds
}
