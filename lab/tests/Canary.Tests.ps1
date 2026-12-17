# Pester 5 tests for the v7 canary (deploy/canary). Process starts and scheduled task cmdlets
# are mocked: nothing runs and nothing is registered.

BeforeAll {
    $canary = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'deploy\canary'
    . (Join-Path $canary 'Invoke-DaredevilCanary.ps1')
    . (Join-Path $canary 'Install-DaredevilCanary.ps1')
    . (Join-Path $canary 'Uninstall-DaredevilCanary.ps1')
}

Describe 'Get-DaredevilCanaryToken' {
    It 'rounds down to the beat slot in UTC' {
        $now = [datetime]::new(2026, 11, 9, 14, 7, 3, [DateTimeKind]::Utc)
        Get-DaredevilCanaryToken -Marker 'DDCANARY' -IntervalMinutes 15 -Now $now |
            Should -Be 'DDCANARY-202611091400'
    }

    It 'gives the same token anywhere in the slot and a new one in the next' {
        $a = [datetime]::new(2026, 11, 9, 23, 45, 0, [DateTimeKind]::Utc)
        $b = [datetime]::new(2026, 11, 9, 23, 59, 59, [DateTimeKind]::Utc)
        $c = [datetime]::new(2026, 11, 10, 0, 0, 1, [DateTimeKind]::Utc)
        Get-DaredevilCanaryToken -Marker 'DDCANARY' -IntervalMinutes 15 -Now $a | Should -Be 'DDCANARY-202611092345'
        Get-DaredevilCanaryToken -Marker 'DDCANARY' -IntervalMinutes 15 -Now $b | Should -Be 'DDCANARY-202611092345'
        Get-DaredevilCanaryToken -Marker 'DDCANARY' -IntervalMinutes 15 -Now $c | Should -Be 'DDCANARY-202611100000'
    }
}

Describe 'Invoke-DaredevilCanary' {
    BeforeEach { Mock Start-Process { } }

    It 'starts cmd.exe with rem and the token' {
        $now = [datetime]::new(2026, 11, 9, 14, 7, 3, [DateTimeKind]::Utc)
        $beat = Invoke-DaredevilCanary -Marker 'DDCANARY' -IntervalMinutes 15 -Now $now
        $beat.Token | Should -Be 'DDCANARY-202611091400'
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
            $FilePath -like '*\System32\cmd.exe' -and ($ArgumentList -join ' ') -eq '/c rem DDCANARY-202611091400'
        }
    }

    It 'starts nothing with -WhatIf' {
        Invoke-DaredevilCanary -Marker 'DDCANARY' -IntervalMinutes 15 -WhatIf | Out-Null
        Should -Invoke Start-Process -Times 0 -Exactly
    }
}

Describe 'Install-DaredevilCanary' {
    BeforeEach {
        Mock Test-Path { $true }
        Mock New-Item { }
        Mock Copy-Item { }
        Mock New-ScheduledTaskAction { [pscustomobject]@{ Arguments = $Argument } }
        Mock New-ScheduledTaskTrigger { [pscustomobject]@{} }
        Mock New-ScheduledTaskPrincipal { [pscustomobject]@{ UserId = $UserId } }
        Mock New-ScheduledTaskSettingsSet { [pscustomobject]@{} }
        # The real parameters are typed CimInstance[]: drop the types so the fakes above bind.
        Mock Register-ScheduledTask { } -RemoveParameterType Action, Trigger, Principal, Settings
    }

    It 'registers one SYSTEM task under \Daredevil\ that runs the copied script' {
        $result = Install-DaredevilCanary -InstallPath 'C:\canary' -Marker 'DDCANARY' -IntervalMinutes 15
        $result.Installed | Should -BeTrue
        Should -Invoke Copy-Item -Times 1 -Exactly
        Should -Invoke New-ScheduledTaskPrincipal -ParameterFilter { $UserId -eq 'SYSTEM' }
        Should -Invoke New-ScheduledTaskAction -ParameterFilter {
            $Argument -like '*Invoke-DaredevilCanary.ps1*-Marker DDCANARY -IntervalMinutes 15'
        }
        Should -Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
            $TaskPath -eq '\Daredevil\' -and $TaskName -eq 'Daredevil Canary'
        }
    }

    It 'changes nothing with -WhatIf' {
        Install-DaredevilCanary -InstallPath 'C:\canary' -Marker 'DDCANARY' -IntervalMinutes 15 -WhatIf | Out-Null
        Should -Invoke Copy-Item -Times 0 -Exactly
        Should -Invoke Register-ScheduledTask -Times 0 -Exactly
    }
}

Describe 'Uninstall-DaredevilCanary' {
    BeforeEach {
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskName = 'Daredevil Canary' } }
        Mock Unregister-ScheduledTask { }
        Mock Test-Path { $true }
        Mock Remove-Item { }
    }

    It 'unregisters the task and removes the folder' {
        $result = Uninstall-DaredevilCanary -InstallPath 'C:\canary'
        $result.Removed | Should -BeTrue
        Should -Invoke Unregister-ScheduledTask -Times 1 -Exactly
        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\canary' }
    }

    It 'is a no-op when nothing is installed' {
        Mock Get-ScheduledTask { $null }
        Mock Test-Path { $false }
        (Uninstall-DaredevilCanary -InstallPath 'C:\canary').Removed | Should -BeFalse
        Should -Invoke Unregister-ScheduledTask -Times 0 -Exactly
        Should -Invoke Remove-Item -Times 0 -Exactly
    }
}
