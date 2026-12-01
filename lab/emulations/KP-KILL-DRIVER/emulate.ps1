<#
.SYNOPSIS
    KP-KILL-DRIVER: loads Daredevil's benign, test-signed ddtest.sys on a lab VM.

.DESCRIPTION
    Stand-in for the first step of a BYOVD EDR killer (T1068): install and start a signed kernel
    driver that is on a vulnerable-driver list. The driver is ddtest.sys, built from src/ddtest.c,
    which only logs on load and unload. The "list" is a test copy: test-blocklist.local.jsonl.

    Safety rails, all checked before anything changes:
      * the host is a marked lab host (Assert-LabHost);
      * test signing is on (bcdedit /enum, read-only; this script never changes boot settings);
      * the file is signed by the lab-only "CN=Daredevil Test Signing" certificate;
      * its SHA256 is listed with category "test" in the local test blocklist, so only a driver
        the operator built and registered can be loaded;
      * the DaredevilTest service does not already exist.
    Expected telemetry: System 7045 (service installed), Sysmon 6 and MDE DriverLoad, which DD-007
    alerts on.

.PARAMETER DriverPath
    Path of the signed ddtest.sys on the lab VM.

.PARAMETER BlocklistPath
    The local test blocklist that must list the driver's SHA256.

.EXAMPLE
    .\emulate.ps1 -DriverPath C:\Daredevil\ddtest\ddtest.sys -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $DriverPath = 'C:\Daredevil\ddtest\ddtest.sys',
    [string] $BlocklistPath = (Join-Path $PSScriptRoot 'test-blocklist.local.jsonl')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Get-KpTestDriverHashList {
    <#
    .SYNOPSIS
        Upper-case SHA256 values listed with category "test" in a Scent JSONL blocklist.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string] $Path)
    if (-not (Test-Path $Path)) { return @() }
    $hashes = foreach ($line in @(Get-Content -Path $Path)) {
        if (-not $line.Trim()) { continue }
        $row = $line | ConvertFrom-Json
        if ($row.PSObject.Properties['category'] -and $row.category -eq 'test') {
            ([string]$row.sha256).ToUpperInvariant()
        }
    }
    return @($hashes)
}

function Assert-KpTestDriver {
    <#
    .SYNOPSIS
        Throws unless the file is the operator's own test-signed, test-listed ddtest.sys.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $DriverPath,
        [Parameter(Mandatory)][string] $BlocklistPath
    )
    if (-not (Test-Path $DriverPath)) { throw "Driver not found: $DriverPath (build it first, see README)." }
    $bcd = @(Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/enum', '{current}')) -join "`n"
    if ($bcd -notmatch '(?im)^\s*testsigning\s+Yes\s*$') {
        throw 'Test signing is off. Enable it on the lab VM first (see README).'
    }
    $signature = Get-AuthenticodeSignature -FilePath $DriverPath
    $subject = ''
    if ($signature.SignerCertificate) { $subject = [string]$signature.SignerCertificate.Subject }
    if ($subject -notmatch '(^|,\s*)CN=Daredevil Test Signing(,|$)') {
        throw "Refusing: $DriverPath is not signed by the lab 'Daredevil Test Signing' certificate."
    }
    $sha256 = (Get-FileHash -Path $DriverPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($sha256 -notin @(Get-KpTestDriverHashList -Path $BlocklistPath)) {
        throw "Refusing: SHA256 $sha256 is not listed with category 'test' in $BlocklistPath."
    }
    return $sha256
}

function Invoke-KpKillDriver {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $DriverPath,
        [Parameter(Mandatory)][string] $BlocklistPath
    )
    $service = 'DaredevilTest'
    Assert-LabHost
    $sha256 = Assert-KpTestDriver -DriverPath $DriverPath -BlocklistPath $BlocklistPath
    $exists = $true
    try { Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('query', $service) | Out-Null }
    catch { $exists = $false }
    if ($exists) { throw "Service $service already exists: run revert.ps1 first." }
    if (-not $PSCmdlet.ShouldProcess($DriverPath, "Install and start kernel service $service")) { return }

    $create = @('create', $service, 'type=', 'kernel', 'start=', 'demand', 'binPath=', $DriverPath)
    Invoke-LabNative -FilePath 'sc.exe' -ArgumentList $create | Out-Null
    Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('start', $service) | Out-Null
    $state = @(Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('query', $service)) -join "`n"
    $running = $state -match 'STATE\s+:\s+\d+\s+RUNNING'
    Write-LabLog "ddtest.sys loaded as $service (SHA256 $sha256, running=$running); expect Sysmon 6 and DriverLoad: DD-007"
    [pscustomobject]@{ Technique = 'KP-KILL-DRIVER'; Service = $service; Sha256 = $sha256; Running = $running }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillDriver -DriverPath $DriverPath -BlocklistPath $BlocklistPath
}
