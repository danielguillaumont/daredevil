<#
.SYNOPSIS
    Reverts KP-SILENCE-DNS: restores the hosts file and flushes the DNS cache.

.DESCRIPTION
    Copies the backup taken by emulate.ps1 back over the hosts file. Without a backup it removes
    every line carrying the Kingpin marker instead. Then it flushes the DNS cache and verifies
    that no marker line is left. Throws otherwise, so Kingpin falls back to the Hyper-V
    checkpoint.

.PARAMETER HostsPath
    The hosts file.

.PARAMETER BackupPath
    Backup written by emulate.ps1.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $HostsPath = (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'),
    [string] $BackupPath = (Join-Path $env:ProgramData 'Daredevil\kingpin\KP-SILENCE-DNS.hosts')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpSilenceDnsSinkholeRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $HostsPath,
        [Parameter(Mandatory)][string] $BackupPath
    )
    Assert-LabHost
    $marker = '# daredevil-kingpin KP-SILENCE-DNS'
    if (-not $PSCmdlet.ShouldProcess($HostsPath, 'Remove the Kingpin sinkhole entries')) { return }

    $fromBackup = Test-Path $BackupPath
    if ($fromBackup) {
        Copy-Item -Path $BackupPath -Destination $HostsPath -Force
    } else {
        $kept = @(Get-Content -Path $HostsPath) -notmatch [regex]::Escape($marker)
        Set-Content -Path $HostsPath -Value $kept -Encoding ascii
    }
    Invoke-LabNative -FilePath 'ipconfig.exe' -ArgumentList @('/flushdns') | Out-Null
    $left = @(@(Get-Content -Path $HostsPath) -match [regex]::Escape($marker))
    if ($left.Count -gt 0) {
        throw "Revert failed: $($left.Count) Kingpin line(s) still in $HostsPath."
    }
    if ($fromBackup) { Remove-Item -Path $BackupPath -ErrorAction SilentlyContinue }
    Write-LabLog 'hosts file restored and DNS cache flushed'
    [pscustomobject]@{ Technique = 'KP-SILENCE-DNS'; Reverted = $true; FromBackup = $fromBackup }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpSilenceDnsSinkholeRevert -HostsPath $HostsPath -BackupPath $BackupPath
}
