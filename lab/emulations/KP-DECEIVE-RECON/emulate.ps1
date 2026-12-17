<#
.SYNOPSIS
    KP-DECEIVE-RECON: reads the Defender exclusion list with reg query.

.DESCRIPTION
    Emulates security software discovery (T1518.001): reg.exe queries
    HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions. Read-only. Expected telemetry: a
    process start of reg.exe with that command line (DD-021).

.EXAMPLE
    .\emulate.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

$script:ExclusionsKey = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'

function Invoke-KpDeceiveRecon {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    Assert-LabHost
    if (-not $PSCmdlet.ShouldProcess($script:ExclusionsKey, 'reg query')) { return }
    $output = Invoke-LabNative -FilePath 'reg.exe' -ArgumentList @('query', $script:ExclusionsKey, '/s')
    Write-LabLog 'Defender exclusions read with reg query (expect DD-021)'
    [pscustomobject]@{ Technique = 'KP-DECEIVE-RECON'; Applied = $true; Lines = @($output).Count }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveRecon
}
