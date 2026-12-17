# Pester 5 tests for the v3 "new blindings" script emulations. Every Defender cmdlet and native
# call is mocked through Register-LabSafetyMock; reads are mocked per test.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $emulations = Join-Path $labRoot 'emulations'
    foreach ($id in 'KP-DECEIVE-EXCLUSION', 'KP-DECEIVE-RECON', 'KP-KILL-SAFEBOOT') {
        . (Join-Path $emulations "$id\emulate.ps1")
        . (Join-Path $emulations "$id\revert.ps1")
    }
}

Describe 'KP-DECEIVE-EXCLUSION' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
        Mock Test-Path { $false }
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = @() } }
    }

    It 'adds an exclusion only for a folder under C:\DaredevilLab' {
        $result = Invoke-KpDeceiveExclusion -Path 'C:\DaredevilLab\excluded'
        $result.Applied | Should -BeTrue
        Should -Invoke Add-MpPreference -Times 1 -Exactly -ParameterFilter {
            $ExclusionPath -eq 'C:\DaredevilLab\excluded'
        }
        { Invoke-KpDeceiveExclusion -Path 'C:\Users\Public' } | Should -Throw
    }

    It 'refuses off-lab hosts and does nothing with -WhatIf' {
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpDeceiveExclusion -Path 'C:\DaredevilLab\excluded' } | Should -Throw
        Mock Assert-LabHost { }
        Invoke-KpDeceiveExclusion -Path 'C:\DaredevilLab\excluded' -WhatIf | Out-Null
        Should -Invoke Add-MpPreference -Times 0 -Exactly
    }

    It 'revert removes the exclusion and throws if it survives' {
        $result = Invoke-KpDeceiveExclusionRevert -Path 'C:\DaredevilLab\excluded'
        $result.Reverted | Should -BeTrue
        Should -Invoke Remove-MpPreference -Times 1 -Exactly
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = @('C:\DaredevilLab\excluded') } }
        { Invoke-KpDeceiveExclusionRevert -Path 'C:\DaredevilLab\excluded' } |
            Should -Throw '*Revert failed*'
    }
}

Describe 'KP-DECEIVE-RECON' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
        Mock Invoke-LabNative { 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' }
    }

    It 'reads the Exclusions key with reg query' {
        $result = Invoke-KpDeceiveRecon
        $result.Applied | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'reg.exe' -and $ArgumentList[0] -eq 'query' -and
            $ArgumentList[1] -like '*Windows Defender\Exclusions'
        }
    }

    It 'revert changes nothing' {
        (Invoke-KpDeceiveReconRevert).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }
}

Describe 'KP-KILL-SAFEBOOT' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
        $script:enum = "identifier {current}`npath \Windows\system32\winload.efi"
        Mock Invoke-LabNative { if ($ArgumentList[0] -eq '/enum') { $script:enum } }
    }

    It 'sets safeboot network without rebooting' {
        (Invoke-KpKillSafeBoot).Applied | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $ArgumentList[0] -eq '/set' -and $ArgumentList[2] -eq 'safeboot'
        }
    }

    It 'refuses when safeboot is already set' {
        $script:enum = "identifier {current}`nsafeboot                Minimal"
        { Invoke-KpKillSafeBoot } | Should -Throw '*already set*'
    }

    It 'revert deletes the value and throws if it survives' {
        $script:enum = "identifier {current}`nsafeboot                Network"
        Mock Invoke-LabNative {
            if ($ArgumentList[0] -eq '/deletevalue') { $script:enum = 'identifier {current}' }
            elseif ($ArgumentList[0] -eq '/enum') { $script:enum }
        }
        (Invoke-KpKillSafeBootRevert).Reverted | Should -BeTrue
        Mock Invoke-LabNative { if ($ArgumentList[0] -eq '/enum') { "safeboot                Network" } }
        { Invoke-KpKillSafeBootRevert } | Should -Throw '*Revert failed*'
    }
}

Describe 'KP-ERASE-CMDLINE' {
    BeforeAll {
        $emulations = Join-Path (Split-Path -Parent $PSScriptRoot) 'emulations'
        . (Join-Path $emulations 'KP-ERASE-CMDLINE\emulate.ps1')
        . (Join-Path $emulations 'KP-ERASE-CMDLINE\revert.ps1')
    }
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
        Mock Test-Path { $true }
        Mock Get-ItemProperty { [pscustomobject]@{ ProcessCreationIncludeCmdLine_Enabled = 1 } }
    }

    It 'saves the previous value, then sets it to 0' {
        $result = Invoke-KpEraseCmdline -StatePath 'C:\state.json'
        $result.Previous | Should -Be 1
        Should -Invoke Set-Content -Times 1 -Exactly
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 0 }
    }

    It 'revert restores the saved value and throws if it does not stick' {
        Mock Get-Content { '{"technique":"KP-ERASE-CMDLINE","value":1}' }
        (Invoke-KpEraseCmdlineRevert -StatePath 'C:\state.json').Reverted | Should -BeTrue
        Should -Invoke Set-ItemProperty -Times 1 -Exactly -ParameterFilter { $Value -eq 1 }
        Mock Get-ItemProperty { [pscustomobject]@{ ProcessCreationIncludeCmdLine_Enabled = 0 } }
        { Invoke-KpEraseCmdlineRevert -StatePath 'C:\state.json' } | Should -Throw '*Revert failed*'
    }
}
