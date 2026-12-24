<#
.SYNOPSIS
    Reverts KP-DECEIVE-RECON: nothing to undo.

.DESCRIPTION
    The emulation only reads the registry. This script exists because Kingpin refuses
    techniques without a revert.ps1, and reports the run as reverted.

.EXAMPLE
    .\revert.ps1
#>
# SupportsShouldProcess so Kingpin's -Confirm:$false binds; nothing here changes the host.
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Invoke-KpDeceiveReconRevert {
    [CmdletBinding()]
    param()
    Assert-LabHost
    Write-LabLog 'KP-DECEIVE-RECON changed nothing; nothing to revert'
    [pscustomobject]@{ Technique = 'KP-DECEIVE-RECON'; Reverted = $true }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpDeceiveReconRevert
}
