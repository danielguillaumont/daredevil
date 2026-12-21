# Pester 5 tests for lab/tools and lab/onboarding. Every system-changing command is mocked.

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    . (Join-Path $labRoot 'onboarding\Set-LabMarker.ps1')
    . (Join-Path $labRoot 'onboarding\Set-LabAuditPolicy.ps1')
    . (Join-Path $labRoot 'onboarding\Install-LabSysmon.ps1') -SysmonPath 'X:\none'
    $script:RealName = $env:COMPUTERNAME
}

AfterAll {
    $env:COMPUTERNAME = $script:RealName
}

Describe 'Lab host guard' {
    BeforeEach { Register-LabSafetyMock }
    AfterEach { $env:COMPUTERNAME = $script:RealName }

    It 'accepts lab names and rejects everything else' -ForEach @(
        @{ Name = 'WIN11-LAB-01'; Ok = $true }
        @{ Name = 'win11-lab-02'; Ok = $true }
        @{ Name = 'SRV22-LAB-DC'; Ok = $true }
        @{ Name = 'WIN11-LAB-10'; Ok = $false }
        @{ Name = 'DANIEL-LAPTOP'; Ok = $false }
        @{ Name = 'WIN11-LAB-01-PROD'; Ok = $false }
    ) {
        Test-LabHostName -ComputerName $Name | Should -Be $Ok
    }

    It 'refuses a non-lab computer even with the marker' {
        $env:COMPUTERNAME = 'DANIEL-LAPTOP'
        Mock Get-LabMarker { 1 }
        { Assert-LabHost } | Should -Throw '*not a Daredevil lab host*'
    }

    It 'refuses a lab-named computer without the marker' {
        $env:COMPUTERNAME = 'WIN11-LAB-02'
        Mock Get-LabMarker { $null }
        { Assert-LabHost } | Should -Throw '*lab marker*'
    }

    It 'refuses a wrong marker value' {
        $env:COMPUTERNAME = 'WIN11-LAB-02'
        Mock Get-LabMarker { 0 }
        { Assert-LabHost } | Should -Throw '*lab marker*'
    }

    It 'passes on a marked lab host and when the marker check is skipped' {
        $env:COMPUTERNAME = 'WIN11-LAB-02'
        Mock Get-LabMarker { 1 }
        { Assert-LabHost } | Should -Not -Throw
        Mock Get-LabMarker { $null }
        { Assert-LabHost -SkipMarker } | Should -Not -Throw
    }
}

Describe 'Set-LabMarker' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Test-Path { $false }
    }
    AfterEach { $env:COMPUTERNAME = $script:RealName }

    It 'writes the marker on a lab host' {
        $env:COMPUTERNAME = 'WIN11-LAB-01'
        Set-DaredevilLabMarker
        Should -Invoke New-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'HKLM:\SOFTWARE\Daredevil' }
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'Lab' -and $Value -eq 1
        }
    }

    It 'never writes on a non-lab host' {
        $env:COMPUTERNAME = 'DANIEL-LAPTOP'
        { Set-DaredevilLabMarker } | Should -Throw
        Should -Invoke New-ItemProperty -Times 0 -Exactly
    }

    It 'honours -WhatIf' {
        $env:COMPUTERNAME = 'WIN11-LAB-01'
        Set-DaredevilLabMarker -WhatIf
        Should -Invoke New-ItemProperty -Times 0 -Exactly
    }

    It 'removes the marker with -Remove' {
        $env:COMPUTERNAME = 'WIN11-LAB-01'
        Set-DaredevilLabMarker -Remove
        Should -Invoke Remove-ItemProperty -Times 1 -Exactly
    }
}

Describe 'Set-LabAuditPolicy' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
    }

    It 'keeps an existing backup (it holds the pre-lab policy) and still sets every subcategory' {
        Set-DaredevilAuditPolicy -BackupPath 'C:\ProgramData\Daredevil\backup.csv'
        Should -Invoke Invoke-LabNative -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -eq '/backup' }
        Should -Invoke Invoke-LabNative -Times 7 -Exactly -ParameterFilter { $ArgumentList[0] -eq '/set' }
    }

    It 'backs up first, then sets every subcategory through Invoke-LabNative' {
        Mock Test-Path { $false } -ParameterFilter { $Path -like '*backup.csv' }
        Set-DaredevilAuditPolicy -BackupPath 'C:\ProgramData\Daredevil\backup.csv'
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq '/backup' }
        Should -Invoke Invoke-LabNative -Times 7 -Exactly -ParameterFilter { $ArgumentList[0] -eq '/set' }
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $ArgumentList -contains '/subcategory:Other Policy Change Events' -and
            $ArgumentList -contains '/success:enable'
        }
    }

    It 'stops when the guard refuses' {
        Mock Assert-LabHost { throw 'not a lab host' }
        { Set-DaredevilAuditPolicy -BackupPath 'C:\x.csv' } | Should -Throw
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }
}

Describe 'Install-LabSysmon' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
    }

    It 'installs when Sysmon is absent' {
        Mock Get-Service { $null }
        Install-DaredevilSysmon -SysmonPath 'C:\Tools\Sysmon' -ConfigPath 'C:\cfg.xml'
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-i' }
    }

    It 'updates the configuration when Sysmon is present' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64' } }
        Install-DaredevilSysmon -SysmonPath 'C:\Tools\Sysmon' -ConfigPath 'C:\cfg.xml'
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq '-c' }
    }

    It 'refuses when the executable is missing' {
        Mock Test-Path { $false }
        { Install-DaredevilSysmon -SysmonPath 'C:\none' -ConfigPath 'C:\cfg.xml' } | Should -Throw '*Sysmon64.exe*'
    }
}
