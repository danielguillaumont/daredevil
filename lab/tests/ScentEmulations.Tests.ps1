# Pester 5 tests for KP-KILL-DRIVER. Nothing here loads a driver or touches boot settings:
# every native call (bcdedit, sc.exe) goes through Invoke-LabNative, which is mocked, and the
# signature and hash reads are mocked too.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $technique = Join-Path $labRoot 'emulations\KP-KILL-DRIVER'
    . (Join-Path $technique 'emulate.ps1')
    . (Join-Path $technique 'revert.ps1')
    $script:Sha = 'AB' * 32
    $script:Listed = '{"sha256":"' + $script:Sha.ToLower() + '","name":"ddtest.sys","category":"test"}'
    $script:Driver = 'C:\Daredevil\ddtest\ddtest.sys'
    $script:List = 'C:\lab\test-blocklist.local.jsonl'
}

Describe 'KP-KILL-DRIVER emulate' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
        Mock Get-Content { '', $script:Listed, '{"sha256":"cd","category":"vulnerable driver"}' }
        Mock Get-FileHash { [pscustomobject]@{ Hash = $script:Sha } }
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = [pscustomobject]@{ Subject = 'CN=Daredevil Test Signing' } }
        }
        Mock Invoke-LabNative { 'testsigning             Yes' } -ParameterFilter { $FilePath -eq 'bcdedit.exe' }
        Mock Invoke-LabNative { throw 'service does not exist' } -ParameterFilter {
            $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'query'
        }
    }

    It 'checks every rail, then creates and starts the kernel service' {
        $script:Queries = 0
        Mock Invoke-LabNative {
            $script:Queries++
            if ($script:Queries -eq 1) { throw 'service does not exist' }
            'STATE              : 4  RUNNING'
        } -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'query' }
        $result = Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List
        $result.Sha256 | Should -Be $script:Sha
        $result.Running | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'create' -and $ArgumentList[1] -eq 'DaredevilTest' -and
            ($ArgumentList -join ' ') -match 'type= kernel' -and $ArgumentList[-1] -eq $script:Driver
        }
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'start' -and $ArgumentList[1] -eq 'DaredevilTest'
        }
    }

    It 'refuses when test signing is off' {
        Mock Invoke-LabNative { 'testsigning             No' } -ParameterFilter { $FilePath -eq 'bcdedit.exe' }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*Test signing is off*'
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'create' }
    }

    It 'refuses a driver not signed by the lab test certificate' {
        Mock Get-AuthenticodeSignature {
            [pscustomobject]@{ SignerCertificate = [pscustomobject]@{ Subject = 'CN=Some Vendor, O=Vendor' } }
        }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*not signed by the lab*'
        Mock Get-AuthenticodeSignature { [pscustomobject]@{ SignerCertificate = $null } }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*not signed by the lab*'
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'create' }
    }

    It 'refuses a hash that is not on the local test blocklist' {
        Mock Get-FileHash { [pscustomobject]@{ Hash = 'CD' * 32 } }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw "*not listed with category 'test'*"
        Mock Get-FileHash { [pscustomobject]@{ Hash = $script:Sha } }
        Mock Test-Path { $false } -ParameterFilter { $Path -eq $script:List }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw "*not listed*"
    }

    It 'refuses off a lab host, when the service exists, or a missing file; -WhatIf changes nothing' {
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*not a lab host*'
        Mock Assert-LabHost { }
        Mock Invoke-LabNative { 'STATE : 4 RUNNING' } -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'query' }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*already exists*'
        Mock Invoke-LabNative { throw 'missing' } -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'query' }
        Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List -WhatIf | Out-Null
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -in 'create', 'start' }
        Mock Test-Path { $false } -ParameterFilter { $Path -eq $script:Driver }
        { Invoke-KpKillDriver -DriverPath $script:Driver -BlocklistPath $script:List } | Should -Throw '*Driver not found*'
    }
}

Describe 'KP-KILL-DRIVER revert' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Write-LabLog { }
    }

    It 'stops and deletes the service, then verifies it is gone' {
        $script:Queries = 0
        Mock Invoke-LabNative {
            $script:Queries++
            if ($script:Queries -gt 1) { throw 'service does not exist' }
            'STATE : 4 RUNNING'
        } -ParameterFilter { $FilePath -eq 'sc.exe' -and $ArgumentList[0] -eq 'query' }
        (Invoke-KpKillDriverRevert).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'stop' }
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'delete' }
    }

    It 'treats a missing service as reverted and still deletes when stop fails' {
        Mock Invoke-LabNative { throw 'service does not exist' } -ParameterFilter { $ArgumentList[0] -eq 'query' }
        (Invoke-KpKillDriverRevert).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'delete' }

        $script:Queries = 0
        Mock Invoke-LabNative {
            $script:Queries++
            if ($script:Queries -gt 1) { throw 'gone' }
            'STATE : 1 STOPPED'
        } -ParameterFilter { $ArgumentList[0] -eq 'query' }
        Mock Invoke-LabNative { throw 'The service has not been started.' } -ParameterFilter { $ArgumentList[0] -eq 'stop' }
        (Invoke-KpKillDriverRevert).Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq 'delete' }
    }

    It 'throws when the service survives the delete' {
        Mock Invoke-LabNative { 'STATE : 4 RUNNING' } -ParameterFilter { $ArgumentList[0] -eq 'query' }
        { Invoke-KpKillDriverRevert } | Should -Throw '*Revert failed*'
    }
}
