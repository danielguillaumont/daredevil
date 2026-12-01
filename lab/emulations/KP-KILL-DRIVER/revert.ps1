<#
.SYNOPSIS
    Reverts KP-KILL-DRIVER: unloads ddtest.sys and deletes the DaredevilTest kernel service.

.DESCRIPTION
    Stops the service (the driver implements unload), deletes it and verifies that sc.exe no
    longer knows it. A service that is already gone counts as reverted. Throws if the service is
    still registered afterwards, so Kingpin falls back to the Hyper-V checkpoint. The driver file
    and test-signing mode are lab prerequisites and are left in place.

.EXAMPLE
    .\revert.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Assert-LabHost -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\tools\LabCommon.ps1')
}

function Test-KpTestDriverService {
    <#
    .SYNOPSIS
        True while the DaredevilTest service is registered.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('query', 'DaredevilTest') | Out-Null
        return $true
    }
    catch {
        return $false
    }
}

function Invoke-KpKillDriverRevert {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $service = 'DaredevilTest'
    Assert-LabHost
    if (-not (Test-KpTestDriverService)) {
        Write-LabLog "$service is not installed: nothing to revert"
        return [pscustomobject]@{ Technique = 'KP-KILL-DRIVER'; Reverted = $true; Service = $service }
    }
    if (-not $PSCmdlet.ShouldProcess($service, 'Stop and delete the kernel service')) { return }
    try {
        Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('stop', $service) | Out-Null
    }
    catch {
        Write-LabLog "stop failed: $($_.Exception.Message.Split("`n")[0]) (continuing with delete)"
    }
    Invoke-LabNative -FilePath 'sc.exe' -ArgumentList @('delete', $service) | Out-Null
    if (Test-KpTestDriverService) {
        throw "Revert failed: $service is still registered (reboot the VM, then run revert.ps1 again)."
    }
    Write-LabLog "$service stopped and deleted"
    [pscustomobject]@{ Technique = 'KP-KILL-DRIVER'; Reverted = $true; Service = $service }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-KpKillDriverRevert
}
