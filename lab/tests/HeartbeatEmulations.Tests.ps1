# Pester 5 tests for KP-ERASE-ETW. Nothing here touches a real event channel: every wevtutil
# call goes through Invoke-LabNative, which is mocked.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $technique = Join-Path $labRoot 'emulations\KP-ERASE-ETW'
    . (Join-Path $technique 'emulate.ps1')
    . (Join-Path $technique 'revert.ps1')
    $script:Channel = 'Microsoft-Windows-PowerShell/Operational'
    $script:On = "name: $script:Channel`nenabled: true`ntype: Operational"
    $script:Off = "name: $script:Channel`nenabled: false`ntype: Operational"
}

Describe 'KP-ERASE-ETW emulate' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
    }

    It 'disables the channel with wevtutil sl /e:false and checks it took' {
        $script:Reads = 0
        Mock Invoke-LabNative {
            $script:Reads++
            if ($script:Reads -eq 1) { $script:On } else { $script:Off }
        } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        $result = Invoke-KpEraseEtw -Channel $script:Channel
        $result.Disabled | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'wevtutil.exe' -and $ArgumentList[0] -eq 'sl' -and $ArgumentList[1] -eq $script:Channel -and
            $ArgumentList[2] -eq '/e:false'
        }
    }

    It 'refuses an already disabled channel, off-lab hosts, and does nothing with -WhatIf' {
        Mock Invoke-LabNative { $script:Off } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        { Invoke-KpEraseEtw -Channel $script:Channel } | Should -Throw '*already disabled*'
        Mock Invoke-LabNative { $script:On } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        Invoke-KpEraseEtw -Channel $script:Channel -WhatIf | Out-Null
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpEraseEtw -Channel $script:Channel } | Should -Throw '*not a lab host*'
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'sl' }
    }
}

Describe 'KP-ERASE-ETW revert' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
    }

    It 're-enables the channel and verifies it' {
        $script:Reads = 0
        Mock Invoke-LabNative {
            $script:Reads++
            if ($script:Reads -eq 1) { $script:Off } else { $script:On }
        } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        (Invoke-KpEraseEtwRevert -Channel $script:Channel).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $ArgumentList[0] -eq 'sl' -and $ArgumentList[2] -eq '/e:true'
        }
    }

    It 'treats an enabled channel as reverted and throws when re-enabling fails' {
        Mock Invoke-LabNative { $script:On } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        (Invoke-KpEraseEtwRevert -Channel $script:Channel).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'sl' }
        Mock Invoke-LabNative { $script:Off } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        { Invoke-KpEraseEtwRevert -Channel $script:Channel } | Should -Throw '*Revert failed*'
    }
}
