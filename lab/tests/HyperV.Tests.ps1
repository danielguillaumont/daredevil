# Pester 5 tests for lab/hyperv. Hyper-V and networking cmdlets are always mocked. They are
# first shadowed by untyped global stub functions (functions take precedence over cmdlets), so
# the tests behave the same with or without the Hyper-V module and can never reach it.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Hyper-V stubs are signature-only; Mock replaces them')]
param()

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    $script:Stubbed = @('Get-VM', 'New-VM', 'Start-VM', 'Set-VMProcessor', 'Set-VMKeyProtector',
        'Enable-VMTPM', 'Add-VMDvdDrive', 'Get-VMDvdDrive', 'Set-VMFirmware', 'Get-VMSwitch',
        'New-VMSwitch', 'Checkpoint-VM', 'Get-VMSnapshot', 'Restore-VMSnapshot',
        'Remove-VMSnapshot', 'New-NetIPAddress', 'New-NetNat', 'Get-NetAdapter')
    # Stub signature covers every parameter the lab scripts pass, untyped, so ParameterFilter
    # can see bound values and fake objects bind. Mocks replace these before any test runs.
    $stub = {
        [CmdletBinding(SupportsShouldProcess)]
        param(
            $Name, $VMName, $SnapshotName, $SwitchType, $Generation, $MemoryStartupBytes,
            $Path, $NewVHDPath, $NewVHDSizeBytes, $SwitchName, $Count,
            [switch] $NewLocalKeyProtector, $FirstBootDevice, $VMSnapshot, $IPAddress,
            $PrefixLength, $InterfaceIndex, $InternalIPInterfaceAddressPrefix
        )
    }
    foreach ($name in $script:Stubbed) {
        Set-Item -Path "function:global:$name" -Value $stub -Force
    }
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    . (Join-Path $labRoot 'hyperv\LabCheckpoint.ps1')
    . (Join-Path $labRoot 'hyperv\New-DaredevilLab.ps1') -IsoPath 'X:\none.iso'
}

AfterAll {
    foreach ($name in $script:Stubbed) {
        Remove-Item -Path "function:global:$name" -ErrorAction SilentlyContinue
    }
}

Describe 'LabCheckpoint' {
    BeforeEach { Register-LabSafetyMock }

    It 'checkpoints a lab VM with a run-scoped name' {
        Save-LabCheckpoint -VmName 'WIN11-LAB-02' -RunId 'kp-20261109-1'
        Should -Invoke Checkpoint-VM -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'WIN11-LAB-02' -and $SnapshotName -eq 'daredevil-kingpin-kp-20261109-1'
        }
    }

    It 'refuses non-lab VMs and odd run ids' {
        { Save-LabCheckpoint -VmName 'DC01' -RunId 'x' } | Should -Throw '*not a Daredevil lab VM*'
        { Save-LabCheckpoint -VmName 'WIN11-LAB-02' -RunId 'bad id;rm' } | Should -Throw '*Invalid run id*'
        Should -Invoke Checkpoint-VM -Times 0 -Exactly
    }

    It 'restores, restarts and removes the checkpoint' {
        Mock Get-VMSnapshot { [pscustomobject]@{ Name = 'daredevil-kingpin-r1' } }
        Restore-LabCheckpoint -VmName 'WIN11-LAB-01' -RunId 'r1'
        Should -Invoke Restore-VMSnapshot -Times 1 -Exactly
        Should -Invoke Start-VM -Times 1 -Exactly
        Should -Invoke Remove-VMSnapshot -Times 1 -Exactly
    }

    It 'fails loudly when the checkpoint is missing' {
        Mock Get-VMSnapshot { $null }
        { Restore-LabCheckpoint -VmName 'WIN11-LAB-01' -RunId 'r1' } | Should -Throw '*not found*'
        Should -Invoke Restore-VMSnapshot -Times 0 -Exactly
    }
}

Describe 'New-DaredevilLab' {
    BeforeEach { Register-LabSafetyMock }

    It 'creates a VM only for lab names' {
        Mock Get-VM { $null }
        Mock Get-VMDvdDrive { [pscustomobject]@{ Path = 'X:\none.iso' } }
        New-DaredevilLabVm -Name 'WIN11-LAB-01' -IsoPath 'X:\none.iso' -VmRoot 'C:\vms' `
            -SwitchName 'Daredevil-Lab' -MemoryBytes 4GB -DiskBytes 80GB
        Should -Invoke New-VM -Times 1 -Exactly
        { New-DaredevilLabVm -Name 'PROD-SQL01' -IsoPath 'X:\none.iso' } | Should -Throw '*Refusing*'
    }

    It 'skips existing VMs and switches' {
        Mock Get-VM { [pscustomobject]@{ Name = 'WIN11-LAB-01' } }
        Mock Get-VMSwitch { [pscustomobject]@{ Name = 'Daredevil-Lab' } }
        New-DaredevilLabVm -Name 'WIN11-LAB-01' -IsoPath 'X:\none.iso'
        New-DaredevilLabSwitch -SwitchName 'Daredevil-Lab' -NatPrefix '10.20.0.0/24' -GatewayIp '10.20.0.1'
        Should -Invoke New-VM -Times 0 -Exactly
        Should -Invoke New-VMSwitch -Times 0 -Exactly
    }

    It 'creates an internal NAT switch' {
        Mock Get-VMSwitch { $null }
        Mock Get-NetAdapter { [pscustomobject]@{ Name = 'vEthernet (Daredevil-Lab)'; ifIndex = 42 } }
        New-DaredevilLabSwitch -SwitchName 'Daredevil-Lab' -NatPrefix '10.20.0.0/24' -GatewayIp '10.20.0.1'
        Should -Invoke New-VMSwitch -Times 1 -Exactly -ParameterFilter { $SwitchType -eq 'Internal' }
        Should -Invoke New-NetNat -Times 1 -Exactly
    }
}
