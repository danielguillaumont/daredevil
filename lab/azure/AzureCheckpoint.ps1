<#
.SYNOPSIS
    Checkpoint and restore helpers for the Azure lab VMs: OS-disk snapshots through the Azure CLI.

.DESCRIPTION
    The Azure counterpart of lab/hyperv/LabCheckpoint.ps1, with the same function names, used by
    Kingpin around every run when kingpin.platform is 'azure'. Runs on the operator's machine with
    an `az login` session; nothing here connects to the VM.

    Save-LabCheckpoint takes an incremental snapshot of the VM's OS disk. Restore-LabCheckpoint
    deallocates the VM, creates a disk from the snapshot, swaps it in as the OS disk, starts the
    VM, then deletes the replaced disk and the snapshot. Only VMs whose names match the lab
    pattern, in a resource group tagged purpose=daredevil-lab, are touched.

    VERIFY-IN-LAB: the OS-disk swap on a running lab VM, and the time a restore takes.

.EXAMPLE
    . .\AzureCheckpoint.ps1; Save-LabCheckpoint -VmName SRV22-LAB-01 -RunId kp-123 -ResourceGroup rg-daredevil-lab -WhatIf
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

function Assert-AzureLabTarget {
    <#
    .SYNOPSIS
        Throws unless the VM name is a lab name and the resource group carries the lab tag.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $VmName, [Parameter(Mandatory)][string] $ResourceGroup)
    if (-not (Test-LabHostName -ComputerName $VmName)) {
        throw "Refusing to touch VM '$VmName': not a Daredevil lab VM name."
    }
    if ($ResourceGroup -notmatch '^[A-Za-z0-9_.()-]{1,90}$') { throw "Invalid resource group '$ResourceGroup'" }
    $purpose = Invoke-LabNative -FilePath 'az' -ArgumentList @('group', 'show', '-n', $ResourceGroup,
        '--query', 'tags.purpose', '-o', 'tsv', '--only-show-errors') -WhatIf:$false
    if ("$purpose".Trim() -ne 'daredevil-lab') {
        throw "Refusing to touch resource group '$ResourceGroup': it is not tagged purpose=daredevil-lab."
    }
}

function Get-LabOsDiskId {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $VmName, [Parameter(Mandatory)][string] $ResourceGroup)
    $id = Invoke-LabNative -FilePath 'az' -ArgumentList @('vm', 'show', '-g', $ResourceGroup, '-n', $VmName,
        '--query', 'storageProfile.osDisk.managedDisk.id', '-o', 'tsv', '--only-show-errors') -WhatIf:$false
    return "$id".Trim()
}

function Save-LabCheckpoint {
    <#
    .SYNOPSIS
        Takes an incremental snapshot daredevil-kingpin-<RunId>-<vm> of the VM's OS disk.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $VmName,
        [Parameter(Mandatory)][string] $RunId,
        [Parameter(Mandatory)][string] $ResourceGroup
    )
    Assert-AzureLabTarget -VmName $VmName -ResourceGroup $ResourceGroup
    $name = "$(Get-LabCheckpointName -RunId $RunId)-$($VmName.ToLowerInvariant())"
    $disk = Get-LabOsDiskId -VmName $VmName -ResourceGroup $ResourceGroup
    if ($PSCmdlet.ShouldProcess($VmName, "Snapshot OS disk as '$name'")) {
        Invoke-LabNative -FilePath 'az' -ArgumentList @('snapshot', 'create', '-g', $ResourceGroup, '-n', $name,
            '--source', $disk, '--incremental', 'true', '--sku', 'Standard_LRS',
            '--tags', 'purpose=daredevil-lab', '-o', 'none', '--only-show-errors') | Out-Null
        Write-LabLog "Snapshot $name taken of $VmName"
    }
}

function Restore-LabCheckpoint {
    <#
    .SYNOPSIS
        Puts the run's snapshot back as the VM's OS disk (belt and braces after revert.ps1),
        then deletes the replaced disk and the snapshot.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $VmName,
        [Parameter(Mandatory)][string] $RunId,
        [Parameter(Mandatory)][string] $ResourceGroup
    )
    Assert-AzureLabTarget -VmName $VmName -ResourceGroup $ResourceGroup
    $name = "$(Get-LabCheckpointName -RunId $RunId)-$($VmName.ToLowerInvariant())"
    $snapshot = Invoke-LabNative -FilePath 'az' -ArgumentList @('snapshot', 'show', '-g', $ResourceGroup,
        '-n', $name, '--query', 'id', '-o', 'tsv', '--only-show-errors') -WhatIf:$false
    if (-not "$snapshot".Trim()) { throw "Snapshot '$name' not found for $VmName" }
    $oldDisk = Get-LabOsDiskId -VmName $VmName -ResourceGroup $ResourceGroup
    $newDisk = "osdisk-$($VmName.ToLowerInvariant())-$RunId"
    if ($PSCmdlet.ShouldProcess($VmName, "Restore OS disk from '$name'")) {
        $az = { param([string[]] $Arguments) Invoke-LabNative -FilePath 'az' -ArgumentList ($Arguments + @('--only-show-errors')) }
        & $az @('vm', 'deallocate', '-g', $ResourceGroup, '-n', $VmName) | Out-Null
        $newId = & $az @('disk', 'create', '-g', $ResourceGroup, '-n', $newDisk, '--source', "$snapshot".Trim(),
            '--sku', 'StandardSSD_LRS', '--tags', 'purpose=daredevil-lab', '--query', 'id', '-o', 'tsv')
        & $az @('vm', 'update', '-g', $ResourceGroup, '-n', $VmName, '--os-disk', "$newId".Trim(), '-o', 'none') | Out-Null
        & $az @('vm', 'start', '-g', $ResourceGroup, '-n', $VmName) | Out-Null
        & $az @('disk', 'delete', '--ids', $oldDisk, '--yes') | Out-Null
        & $az @('snapshot', 'delete', '-g', $ResourceGroup, '-n', $name) | Out-Null
        Write-LabLog "Restored $VmName from $name"
    }
}
