<#
.SYNOPSIS
    Checkpoint and restore helpers for Daredevil lab VMs (used by Kingpin around every run).

.DESCRIPTION
    Dot-source this file on the Hyper-V host, or let Kingpin call the functions remotely.
    Only VMs whose names match the lab pattern are accepted.

.EXAMPLE
    . .\LabCheckpoint.ps1; Save-LabCheckpoint -VmName WIN11-LAB-02 -RunId kp-123 -WhatIf
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Test-LabHostName -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function Get-LabCheckpointName {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $RunId)
    if ($RunId -notmatch '^[A-Za-z0-9-]{1,64}$') { throw "Invalid run id '$RunId'" }
    return "daredevil-kingpin-$RunId"
}

function Assert-LabVmName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $VmName)
    if (-not (Test-LabHostName -ComputerName $VmName)) {
        throw "Refusing to touch VM '$VmName': not a Daredevil lab VM name."
    }
}

function Save-LabCheckpoint {
    <#
    .SYNOPSIS
        Takes a checkpoint named daredevil-kingpin-<RunId> before an emulation.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $VmName, [Parameter(Mandatory)][string] $RunId)
    Assert-LabVmName -VmName $VmName
    $name = Get-LabCheckpointName -RunId $RunId
    if ($PSCmdlet.ShouldProcess($VmName, "Checkpoint '$name'")) {
        Checkpoint-VM -Name $VmName -SnapshotName $name
        Write-LabLog "Checkpoint $name taken on $VmName"
    }
}

function Restore-LabCheckpoint {
    <#
    .SYNOPSIS
        Restores the run's checkpoint (belt and braces after revert.ps1) and removes it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string] $VmName, [Parameter(Mandatory)][string] $RunId)
    Assert-LabVmName -VmName $VmName
    $name = Get-LabCheckpointName -RunId $RunId
    $snapshot = Get-VMSnapshot -VMName $VmName -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $snapshot) { throw "Checkpoint '$name' not found on $VmName" }
    if ($PSCmdlet.ShouldProcess($VmName, "Restore and remove checkpoint '$name'")) {
        Restore-VMSnapshot -VMSnapshot $snapshot -Confirm:$false
        Start-VM -Name $VmName
        Remove-VMSnapshot -VMSnapshot $snapshot -Confirm:$false
        Write-LabLog "Restored $VmName to $name"
    }
}
