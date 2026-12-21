# Pester 5 tests for lab/azure. Every Azure CLI call goes through Invoke-LabNative, which is
# always mocked here (SafetyMocks.ps1), so nothing reaches Azure. The mock answers the read-only
# queries the scripts make (resource-group tag, OS disk, snapshot id) and records every call.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    . (Join-Path $labRoot 'azure\AzureCheckpoint.ps1')
    . (Join-Path $labRoot 'azure\Remove-DaredevilAzureLab.ps1')
    . (Join-Path $labRoot 'azure\New-DaredevilAzureLab.ps1')

    function Register-AzMock {
        param([string] $Purpose = 'daredevil-lab')
        $script:AzCalls = [Collections.Generic.List[string]]::new()
        $script:Purpose = $Purpose
        Mock Invoke-LabNative {
            $line = $ArgumentList -join ' '
            $script:AzCalls.Add($line)
            switch -Wildcard ($line) {
                'group show*' { return $script:Purpose }
                'vm show*' { return '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/osdisk-old' }
                'snapshot show*' { return '/subscriptions/s/snapshots/snap' }
                'disk create*' { return '/subscriptions/s/disks/osdisk-new' }
                'account show*' { return '{"name":"Lab","id":"s"}' }
                default { return '' }
            }
        }
    }
}

Describe 'AzureCheckpoint' {
    BeforeEach { Register-LabSafetyMock; Register-AzMock }

    It 'snapshots the OS disk incrementally with a run-scoped name' {
        Save-LabCheckpoint -VmName 'SRV22-LAB-01' -RunId 'kp-1' -ResourceGroup 'rg-daredevil-lab'
        $create = $script:AzCalls | Where-Object { $_ -like 'snapshot create*' }
        $create | Should -HaveCount 1
        $create | Should -BeLike '*-n daredevil-kingpin-kp-1-srv22-lab-01*'
        $create | Should -BeLike '*--source /subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/osdisk-old*'
        $create | Should -BeLike '*--incremental true*'
    }

    It 'refuses non-lab VMs, odd run ids and untagged resource groups' {
        { Save-LabCheckpoint -VmName 'DC01' -RunId 'x' -ResourceGroup 'rg' } | Should -Throw '*not a Daredevil lab VM*'
        { Save-LabCheckpoint -VmName 'SRV22-LAB-01' -RunId 'bad;id' -ResourceGroup 'rg' } | Should -Throw '*Invalid run id*'
        Register-AzMock -Purpose 'production'
        { Save-LabCheckpoint -VmName 'SRV22-LAB-01' -RunId 'x' -ResourceGroup 'rg' } | Should -Throw '*not tagged purpose=daredevil-lab*'
        $script:AzCalls | Where-Object { $_ -like 'snapshot create*' } | Should -BeNullOrEmpty
    }

    It 'restores by swapping in a disk made from the snapshot, then cleans up' {
        Restore-LabCheckpoint -VmName 'SRV22-LAB-01' -RunId 'kp-1' -ResourceGroup 'rg-daredevil-lab'
        $writes = @($script:AzCalls | Where-Object { $_ -notlike '* show *' })
        $writes[0] | Should -BeLike 'vm deallocate*'
        $writes[1] | Should -BeLike 'disk create*--source /subscriptions/s/snapshots/snap*'
        $writes[2] | Should -BeLike 'vm update*--os-disk /subscriptions/s/disks/osdisk-new*'
        $writes[3] | Should -BeLike 'vm start*'
        $writes[4] | Should -BeLike 'disk delete --ids /subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/disks/osdisk-old*'
        $writes[5] | Should -BeLike 'snapshot delete*daredevil-kingpin-kp-1-srv22-lab-01*'
    }

    It 'changes nothing under -WhatIf' {
        Restore-LabCheckpoint -VmName 'SRV22-LAB-01' -RunId 'kp-1' -ResourceGroup 'rg-daredevil-lab' -WhatIf
        $script:AzCalls | Where-Object { $_ -notlike '* show *' } | Should -BeNullOrEmpty
    }
}

Describe 'Remove-DaredevilAzureLab' {
    BeforeEach { Register-LabSafetyMock; Register-AzMock }

    It 'deletes the tagged resource group and turns Defender for Servers off' {
        Remove-DaredevilAzureLab -ResourceGroup 'rg-daredevil-lab' -Confirm:$false
        $script:AzCalls | Should -Contain 'group delete -n rg-daredevil-lab --yes --only-show-errors'
        $script:AzCalls | Where-Object { $_ -like 'security pricing create*--tier free*' } | Should -HaveCount 1
    }

    It 'keeps the Defender plan when asked' {
        Remove-DaredevilAzureLab -ResourceGroup 'rg-daredevil-lab' -KeepDefenderPlan -Confirm:$false
        $script:AzCalls | Where-Object { $_ -like 'security pricing*' } | Should -BeNullOrEmpty
    }

    It 'refuses a resource group without the lab tag' {
        Register-AzMock -Purpose ''
        { Remove-DaredevilAzureLab -ResourceGroup 'rg-prod' -Confirm:$false } | Should -Throw '*not tagged purpose=daredevil-lab*'
        $script:AzCalls | Where-Object { $_ -like 'group delete*' } | Should -BeNullOrEmpty
    }
}

Describe 'New-DaredevilAzureLab' {
    BeforeEach { Register-LabSafetyMock; Register-AzMock }

    It 'refuses VM names outside the lab pattern before calling Azure' {
        { New-DaredevilAzureLab -VmNames @('WEB01') -OperatorIp '203.0.113.7' } | Should -Throw '*not a Daredevil lab VM name*'
        $script:AzCalls | Should -BeNullOrEmpty
    }

    It 'only reads under -WhatIf' {
        New-DaredevilAzureLab -ResourceGroup 'rg-daredevil-lab' -Location 'eastus' -VmNames @('SRV22-LAB-01') `
            -VmSize 'Standard_B2s' -WorkspaceName 'law' -DefenderPlan 'P1' -OperatorIp '203.0.113.7' `
            -AdminUsername 'labadmin' -LabAccountFile 'TestDrive:\none.xml' -WhatIf
        $script:AzCalls | Should -Be @('account show --query {name:name, id:id} -o json --only-show-errors')
    }

    It 'retries the Sentinel deployment while the new workspace tables are missing' {
        $script:Tries = 0
        Mock Start-Sleep { }
        Mock Invoke-LabNative { $script:Tries++; if ($script:Tries -lt 3) { throw 'az exited with code 1 InvalidOutputTable' } }
        Invoke-LabSentinelDeployment -Arguments @('deployment', 'group')
        $script:Tries | Should -Be 3
        Should -Invoke Start-Sleep -Times 2 -Exactly
    }

    It 'does not retry other deployment errors, and gives up at the limit' {
        Mock Start-Sleep { }
        Mock Invoke-LabNative { throw 'az exited with code 1 InvalidTemplate' }
        { Invoke-LabSentinelDeployment -Arguments @('deployment', 'group') } | Should -Throw '*InvalidTemplate*'
        Should -Invoke Invoke-LabNative -Times 1 -Exactly
        Mock Invoke-LabNative { throw 'az exited with code 1 InvalidOutputTable' }
        { Invoke-LabSentinelDeployment -Arguments @('deployment', 'group') -MaxAttempts 2 } | Should -Throw '*InvalidOutputTable*'
        Should -Invoke Start-Sleep -Times 1 -Exactly
    }

    It 'makes a 24-character password with every character class' {
        $plain = [pscredential]::new('x', (Get-LabRandomPassword)).GetNetworkCredential().Password
        $plain.Length | Should -Be 24
        $plain | Should -MatchExactly '[A-Z]'
        $plain | Should -MatchExactly '[a-z]'
        $plain | Should -Match '[0-9]'
        $plain | Should -Match '[^A-Za-z0-9]'
    }
}
