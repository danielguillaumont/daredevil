<#
.SYNOPSIS
    Deletes the Daredevil Azure lab and turns Defender for Servers back off, so nothing keeps
    costing money.

.DESCRIPTION
    Refuses a resource group that is not tagged purpose=daredevil-lab. Deletes it (VMs, disks,
    snapshots, network, the Sentinel workspace) and, unless -KeepDefenderPlan, sets Defender for
    Servers on the subscription back to the free tier. Devices stay listed in the Defender portal
    as inactive until they age out; offboard them there if you want them gone sooner.

.EXAMPLE
    ./lab/azure/Remove-DaredevilAzureLab.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string] $ResourceGroup = 'rg-daredevil-lab',
    [switch] $KeepDefenderPlan
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Test-LabHostName -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function Remove-DaredevilAzureLab {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string] $ResourceGroup, [switch] $KeepDefenderPlan)
    $purpose = Invoke-LabNative -FilePath 'az' -ArgumentList @('group', 'show', '-n', $ResourceGroup,
        '--query', 'tags.purpose', '-o', 'tsv', '--only-show-errors') -WhatIf:$false
    if ("$purpose".Trim() -ne 'daredevil-lab') {
        throw "Refusing to delete resource group '$ResourceGroup': it is not tagged purpose=daredevil-lab."
    }
    if ($PSCmdlet.ShouldProcess($ResourceGroup, 'Delete the resource group and everything in it')) {
        Invoke-LabNative -FilePath 'az' -ArgumentList @('group', 'delete', '-n', $ResourceGroup, '--yes', '--only-show-errors') | Out-Null
        Write-LabLog "Deleted $ResourceGroup"
    }
    if (-not $KeepDefenderPlan -and $PSCmdlet.ShouldProcess('subscription', 'Set Defender for Servers to the free tier')) {
        Invoke-LabNative -FilePath 'az' -ArgumentList @('security', 'pricing', 'create', '-n', 'VirtualMachines',
            '--tier', 'free', '-o', 'none', '--only-show-errors') | Out-Null
        Write-LabLog 'Defender for Servers set back to free'
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Remove-DaredevilAzureLab -ResourceGroup $ResourceGroup -KeepDefenderPlan:$KeepDefenderPlan
}
