# Pester 5 tests for lab/emulations. Defender cmdlets and wevtutil (via Invoke-LabNative) are
# always mocked. Defender cmdlets are first shadowed by untyped global stub functions, so the
# real Defender module can never be reached from these tests.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Defender stubs are signature-only; Mock replaces them')]
param()

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    $script:Stubbed = @('Get-MpPreference', 'Set-MpPreference', 'Get-MpComputerStatus')
    $stub = { [CmdletBinding()] param($DisableRealtimeMonitoring) }
    foreach ($name in $script:Stubbed) {
        Set-Item -Path "function:global:$name" -Value $stub -Force
    }
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $emulations = Join-Path $labRoot 'emulations'
    . (Join-Path $emulations 'KP-DECEIVE-RTP\emulate.ps1')
    . (Join-Path $emulations 'KP-DECEIVE-RTP\revert.ps1')
    . (Join-Path $emulations 'KP-ERASE-LOG\emulate.ps1')
    . (Join-Path $emulations 'KP-ERASE-LOG\revert.ps1')
}

AfterAll {
    foreach ($name in $script:Stubbed) {
        Remove-Item -Path "function:global:$name" -ErrorAction SilentlyContinue
    }
}

Describe 'Every emulation is reversible' {
    It '<Name> has emulate.ps1, revert.ps1, README.md and technique.yaml' -ForEach @(
        Get-ChildItem -Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'emulations') -Directory |
            ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }
    ) {
        foreach ($file in 'technique.yaml', 'README.md') {
            Join-Path $Path $file | Should -Exist
        }
        if (-not (Test-Path (Join-Path $Path 'replay.jsonl'))) {
            Join-Path $Path 'emulate.ps1' | Should -Exist
            Join-Path $Path 'revert.ps1' | Should -Exist
        }
    }

    It '<Name> checks for a lab host before doing anything' -ForEach @(
        Get-ChildItem -Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'emulations') -Recurse -Include 'emulate.ps1', 'revert.ps1' |
            ForEach-Object { @{ Name = "$($_.Directory.Name)/$($_.Name)"; Path = $_.FullName } }
    ) {
        (Get-Content -Path $Path -Raw) | Should -Match 'Assert-LabHost\s*\r?\n'
    }
}

Describe 'KP-DECEIVE-RTP' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Get-MpPreference { [pscustomobject]@{ DisableRealtimeMonitoring = $false } }
        Mock Test-Path { $true }
        Mock Start-Sleep { }
    }

    It 'saves state, then disables real-time protection' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $false } }
        $result = Invoke-KpDeceiveRtp -StatePath 'C:\state\rtp.json'
        $result.Applied | Should -BeTrue
        $result.Blocked | Should -BeFalse
        Should -Invoke Set-Content -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\state\rtp.json' }
        Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $true }
    }

    It 'reports a Tamper Protection block' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $true } }
        $result = Invoke-KpDeceiveRtp -StatePath 'C:\state\rtp.json' -WarningAction SilentlyContinue
        $result.Blocked | Should -BeTrue
    }

    It 'does nothing off-lab or with -WhatIf' {
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpDeceiveRtp -StatePath 'C:\state\rtp.json' } | Should -Throw
        Mock Assert-LabHost { }
        Invoke-KpDeceiveRtp -StatePath 'C:\state\rtp.json' -WhatIf
        Should -Invoke Set-MpPreference -Times 0 -Exactly
    }

    It 'revert restores the saved value and removes the state file' {
        Mock Get-Content { '{"DisableRealtimeMonitoring": false}' }
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $true } }
        $result = Invoke-KpDeceiveRtpRevert -StatePath 'C:\state\rtp.json'
        $result.Reverted | Should -BeTrue
        Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $false }
        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\state\rtp.json' }
    }

    It 'revert defaults to protection on without a state file' {
        Mock Test-Path { $false }
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $true } }
        Invoke-KpDeceiveRtpRevert -StatePath 'C:\state\rtp.json' | Out-Null
        Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $false }
    }

    It 'revert throws when protection does not come back' {
        Mock Get-Content { '{"DisableRealtimeMonitoring": false}' }
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $false } }
        { Invoke-KpDeceiveRtpRevert -StatePath 'C:\state\rtp.json' } | Should -Throw '*Revert failed*'
        Should -Invoke Remove-Item -Times 0 -Exactly -ParameterFilter { $Path -eq 'C:\state\rtp.json' }
    }
}

Describe 'KP-ERASE-LOG' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
    }

    It 'backs up and clears Security and System through wevtutil' {
        $result = Invoke-KpEraseLog -LogName 'Security', 'System' -BackupRoot 'C:\bk'
        $result.Cleared | Should -Be @('Security', 'System')
        Should -Invoke Invoke-LabNative -Times 2 -Exactly -ParameterFilter {
            $FilePath -eq 'wevtutil.exe' -and $ArgumentList[0] -eq 'cl' -and $ArgumentList[2] -like '/bu:C:\bk\*.evtx'
        }
        Should -Invoke Set-Content -Times 1 -Exactly -ParameterFilter { $Path -like 'C:\bk\*' }
    }

    It 'only allows Security, System and Application' {
        { Invoke-KpEraseLog -LogName 'Microsoft-Windows-Sysmon/Operational' -BackupRoot 'C:\bk' } | Should -Throw
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }

    It 'does nothing with -WhatIf' {
        Invoke-KpEraseLog -LogName 'Security' -BackupRoot 'C:\bk' -WhatIf | Out-Null
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }

    It 'revert leaves enabled logs alone' {
        Mock Get-Content { '{"backups": {"Security": "C:\\bk\\Security.evtx"}}' }
        Mock Invoke-LabNative { @('name: Security', 'enabled: true') } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        $result = Invoke-KpEraseLogRevert -BackupRoot 'C:\bk'
        $result.Logs | Should -Be @('Security')
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'sl' }
    }

    It 'revert re-enables a disabled log, and throws if it stays disabled' {
        Mock Test-Path { $false }
        $script:glCalls = 0
        Mock Invoke-LabNative {
            $script:glCalls++
            if ($script:glCalls % 2 -eq 1) { 'enabled: false' } else { 'enabled: true' }
        } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        Invoke-KpEraseLogRevert -BackupRoot 'C:\bk' | Out-Null
        Should -Invoke Invoke-LabNative -Times 2 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'sl' -and $ArgumentList[2] -eq '/e:true' }

        Mock Invoke-LabNative { 'enabled: false' } -ParameterFilter { $ArgumentList[0] -eq 'gl' }
        { Invoke-KpEraseLogRevert -BackupRoot 'C:\bk' } | Should -Throw '*not enabled*'
    }
}
