# Pester 5 tests for the v2 "watch the watcher" emulations. Every registry write is mocked
# through Register-LabSafetyMock; Get-ItemProperty is mocked per test.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $emulations = Join-Path $labRoot 'emulations'
    . (Join-Path $emulations 'KP-DECEIVE-TAG\emulate.ps1')
    . (Join-Path $emulations 'KP-DECEIVE-TAG\revert.ps1')
}

Describe 'KP-DECEIVE-TAG' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ Group = 'finance-laptops' } }
    }

    It 'saves the previous tag, then writes daredevil-ignore' {
        $result = Invoke-KpDeceiveTag -StatePath 'C:\state.json' -Tag 'daredevil-ignore'
        $result.Applied | Should -BeTrue
        $result.Previous | Should -Be 'finance-laptops'
        Should -Invoke Set-Content -Times 1 -Exactly
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'Group' -and $Value -eq 'daredevil-ignore'
        }
    }

    It 'creates the key when it is missing' {
        Mock Test-Path { $false }
        Invoke-KpDeceiveTag -StatePath 'C:\state.json' -Tag 'daredevil-ignore' | Out-Null
        Should -Invoke New-Item -ParameterFilter { $Path -like '*DeviceTagging' }
    }

    It 'refuses off-lab hosts and does nothing with -WhatIf' {
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpDeceiveTag -StatePath 'C:\state.json' -Tag 'daredevil-ignore' } | Should -Throw
        Mock Assert-LabHost { }
        Invoke-KpDeceiveTag -StatePath 'C:\state.json' -Tag 'daredevil-ignore' -WhatIf | Out-Null
        Should -Invoke Set-ItemProperty -Times 0 -Exactly
    }

    It 'revert restores the saved tag' {
        Mock Get-Content { '{"technique":"KP-DECEIVE-TAG","Group":"finance-laptops"}' }
        $result = Invoke-KpDeceiveTagRevert -StatePath 'C:\state.json'
        $result.Reverted | Should -BeTrue
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 'finance-laptops' }
    }

    It 'revert removes the value when there was none, and throws if the tag survives' {
        Mock Get-Content { '{"technique":"KP-DECEIVE-TAG","Group":null}' }
        Mock Get-ItemProperty { $null }
        Invoke-KpDeceiveTagRevert -StatePath 'C:\state.json' | Out-Null
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'Group' }
        Mock Get-ItemProperty { [pscustomobject]@{ Group = 'daredevil-ignore' } }
        { Invoke-KpDeceiveTagRevert -StatePath 'C:\state.json' } | Should -Throw '*Revert failed*'
    }
}
