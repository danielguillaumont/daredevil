# Pester 5 tests for the Phase 2 (Tripwire) emulations. Every system-changing command is
# mocked: Defender and firewall cmdlets are first shadowed by untyped global stub functions so
# the real modules can never be reached, and everything else goes through Register-LabSafetyMock.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stubs are signature-only; Mock replaces them')]
param()

BeforeAll {
    $labRoot = Split-Path -Parent $PSScriptRoot
    $script:Stubbed = @(
        'Get-MpComputerStatus', 'Set-MpPreference',
        'New-NetFirewallRule', 'Get-NetFirewallRule', 'Remove-NetFirewallRule'
    )
    $stub = {
        [CmdletBinding()]
        param($DisableRealtimeMonitoring, $DisplayName, $Group, $Direction, $Action, $Program)
    }
    foreach ($name in $script:Stubbed) {
        Set-Item -Path "function:global:$name" -Value $stub -Force
    }
    . (Join-Path $PSScriptRoot 'SafetyMocks.ps1')
    . (Join-Path $labRoot 'tools\LabCommon.ps1')
    $emulations = Join-Path $labRoot 'emulations'
    foreach ($technique in 'KP-SILENCE-WFP', 'KP-DECEIVE-TAMPER', 'KP-KILL-SVC', 'KP-ERASE-AUDIT', 'KP-ERASE-SYSMON', 'KP-SILENCE-DNS') {
        . (Join-Path $emulations "$technique\emulate.ps1")
        . (Join-Path $emulations "$technique\revert.ps1")
    }
}

AfterAll {
    foreach ($name in $script:Stubbed) {
        Remove-Item -Path "function:global:$name" -ErrorAction SilentlyContinue
    }
}

Describe 'KP-SILENCE-WFP' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
    }

    It 'adds one outbound block rule per binary, all in the Kingpin group' {
        $result = Invoke-KpSilenceWfp -Program 'C:\mde\MsSense.exe', 'C:\mde\SenseCncProxy.exe' -Group 'G'
        $result.Rules.Count | Should -Be 2
        Should -Invoke New-NetFirewallRule -Times 2 -Exactly -ParameterFilter {
            $Group -eq 'G' -and $Direction -eq 'Outbound' -and $Action -eq 'Block'
        }
        Should -Invoke New-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Program -eq 'C:\mde\MsSense.exe' }
    }

    It 'refuses a missing binary, off-lab hosts and does nothing with -WhatIf' {
        Mock Test-Path { $false }
        { Invoke-KpSilenceWfp -Program 'C:\nope.exe' -Group 'G' } | Should -Throw '*not found*'
        Mock Test-Path { $true }
        Mock Assert-LabHost { throw 'not a lab host' }
        { Invoke-KpSilenceWfp -Program 'C:\mde\MsSense.exe' -Group 'G' } | Should -Throw
        Mock Assert-LabHost { }
        Invoke-KpSilenceWfp -Program 'C:\mde\MsSense.exe' -Group 'G' -WhatIf | Out-Null
        Should -Invoke New-NetFirewallRule -Times 0 -Exactly
    }

    It 'revert removes the group and verifies it is empty' {
        $script:calls = 0
        Mock Get-NetFirewallRule {
            $script:calls++
            if ($script:calls -eq 1) { @([pscustomobject]@{ Name = 'a' }, [pscustomobject]@{ Name = 'b' }) }
        }
        $result = Invoke-KpSilenceWfpRevert -Group 'G'
        $result.Removed | Should -Be 2
        Should -Invoke Remove-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Group -eq 'G' }
    }

    It 'revert throws when a rule survives' {
        Mock Get-NetFirewallRule { [pscustomobject]@{ Name = 'a' } }
        { Invoke-KpSilenceWfpRevert -Group 'G' } | Should -Throw '*Revert failed*'
    }
}

Describe 'KP-DECEIVE-TAMPER' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Start-Sleep { }
    }

    It 'attempts the change and reports the block' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true; RealTimeProtectionEnabled = $true } }
        $result = Invoke-KpDeceiveTamper
        $result.Blocked | Should -BeTrue
        Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $true }
    }

    It 'refuses to run with Tamper Protection off' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false; RealTimeProtectionEnabled = $true } }
        { Invoke-KpDeceiveTamper } | Should -Throw '*Tamper Protection is off*'
        Should -Invoke Set-MpPreference -Times 0 -Exactly
    }

    It 'does nothing with -WhatIf' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true; RealTimeProtectionEnabled = $true } }
        Invoke-KpDeceiveTamper -WhatIf | Out-Null
        Should -Invoke Set-MpPreference -Times 0 -Exactly
    }

    It 'revert leaves protection alone when it is on' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $true } }
        (Invoke-KpDeceiveTamperRevert).Reverted | Should -BeTrue
        Should -Invoke Set-MpPreference -Times 0 -Exactly
    }

    It 'revert turns protection back on, and throws if it stays off' {
        $script:calls = 0
        Mock Get-MpComputerStatus {
            $script:calls++
            [pscustomobject]@{ RealTimeProtectionEnabled = ($script:calls -gt 1) }
        }
        Invoke-KpDeceiveTamperRevert | Out-Null
        Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $false }

        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $false } }
        { Invoke-KpDeceiveTamperRevert } | Should -Throw '*Revert failed*'
    }
}

Describe 'KP-KILL-SVC' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
        Mock Start-Sleep { }
    }

    It 'saves the start type, then disables and stops Sysmon' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; StartType = 'Automatic'; Status = 'Stopped' } }
        $result = Invoke-KpKillSvc -ServiceName 'Sysmon64' -StatePath 'C:\state\svc.json'
        $result.Status | Should -Be 'Stopped'
        Should -Invoke Set-Content -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\state\svc.json' }
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq 'Sysmon64' -and "$StartupType" -eq 'Disabled' }
        Should -Invoke Stop-Service -Times 1 -Exactly -ParameterFilter { $Name -eq 'Sysmon64' }
    }

    It 'only allows Sysmon services' {
        { Invoke-KpKillSvc -ServiceName 'WinDefend' -StatePath 'C:\state\svc.json' } | Should -Throw
        Should -Invoke Stop-Service -Times 0 -Exactly
    }

    It 'does nothing with -WhatIf' {
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; StartType = 'Automatic'; Status = 'Running' } }
        Invoke-KpKillSvc -ServiceName 'Sysmon64' -StatePath 'C:\state\svc.json' -WhatIf | Out-Null
        Should -Invoke Set-Service -Times 0 -Exactly
        Should -Invoke Stop-Service -Times 0 -Exactly
    }

    It 'revert restores the saved start type and starts the service' {
        Mock Get-Content { '{"ServiceName": "Sysmon64", "StartType": "Manual"}' }
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        $result = Invoke-KpKillSvcRevert -ServiceName 'Sysmon64' -StatePath 'C:\state\svc.json'
        $result.StartType | Should -Be 'Manual'
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { "$StartupType" -eq 'Manual' }
        Should -Invoke Start-Service -Times 1 -Exactly
        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\state\svc.json' }
    }

    It 'revert never restores Disabled and throws when the service stays down' {
        Mock Get-Content { '{"ServiceName": "Sysmon64", "StartType": "Disabled"}' }
        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Running' } }
        (Invoke-KpKillSvcRevert -ServiceName 'Sysmon64' -StatePath 'C:\state\svc.json').StartType | Should -Be 'Automatic'

        Mock Get-Service { [pscustomobject]@{ Name = 'Sysmon64'; Status = 'Stopped' } }
        { Invoke-KpKillSvcRevert -ServiceName 'Sysmon64' -StatePath 'C:\state\svc.json' } | Should -Throw '*Revert failed*'
    }
}

Describe 'KP-ERASE-AUDIT' {
    BeforeAll {
        $script:Logon = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $script:Header = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
    }

    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
    }

    It 'backs up the policy, then removes success auditing by GUID' {
        Mock Test-Path { $false } -ParameterFilter { $Path -eq 'C:\bk\audit.csv' }
        Mock Test-Path { $true }
        Invoke-KpEraseAudit -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv' | Out-Null
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'auditpol.exe' -and $ArgumentList[0] -eq '/backup' -and $ArgumentList[1] -eq '/file:C:\bk\audit.csv'
        }
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $ArgumentList[0] -eq '/set' -and $ArgumentList[1] -eq "/subcategory:$($script:Logon)" -and $ArgumentList[2] -eq '/success:disable'
        }
    }

    It 'refuses to overwrite an earlier backup, and does nothing with -WhatIf' {
        Mock Test-Path { $true }
        { Invoke-KpEraseAudit -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv' } | Should -Throw '*run revert.ps1 first*'
        Mock Test-Path { $false }
        Invoke-KpEraseAudit -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv' -WhatIf | Out-Null
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }

    It 'revert restores and checks the setting against the backup' {
        Mock Test-Path { $true }
        Mock Get-Content { $script:Header + ',Setting Value'; "LAB,System,Logon,$($script:Logon),Success and Failure,,3" }
        Mock Invoke-LabNative { $script:Header; "LAB,System,Logon,$($script:Logon),Success and Failure," } -ParameterFilter { $ArgumentList[0] -eq '/get' }
        $result = Invoke-KpEraseAuditRevert -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv'
        $result.Setting | Should -Be 'Success and Failure'
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -eq '/restore' }
        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\bk\audit.csv' }
    }

    It 'revert throws on a mismatch or a missing backup' {
        Mock Test-Path { $true }
        Mock Get-Content { $script:Header; "LAB,System,Logon,$($script:Logon),Success and Failure," }
        Mock Invoke-LabNative { $script:Header; "LAB,System,Logon,$($script:Logon),Failure," } -ParameterFilter { $ArgumentList[0] -eq '/get' }
        { Invoke-KpEraseAuditRevert -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv' } | Should -Throw '*Revert failed*'
        Should -Invoke Remove-Item -Times 0 -Exactly -ParameterFilter { $Path -eq 'C:\bk\audit.csv' }

        Mock Test-Path { $false }
        { Invoke-KpEraseAuditRevert -Subcategory $script:Logon -BackupPath 'C:\bk\audit.csv' } | Should -Throw '*No backup*'
    }
}

Describe 'KP-ERASE-SYSMON' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Test-Path { $true }
        Mock Start-Sleep { }
    }

    It 'loads the minimal configuration with sysmon -c' {
        Invoke-KpEraseSysmon -ConfigPath 'C:\kp\minimal-config.xml' -SysmonExe 'Sysmon64.exe' | Out-Null
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'Sysmon64.exe' -and $ArgumentList[0] -eq '-c' -and $ArgumentList[1] -eq 'C:\kp\minimal-config.xml'
        }
    }

    It 'ships a minimal configuration that is valid XML' {
        $path = Join-Path (Split-Path -Parent $PSScriptRoot) 'emulations\KP-ERASE-SYSMON\minimal-config.xml'
        $xml = [xml](Get-Content -Path $path -Raw)
        $xml.Sysmon.schemaversion | Should -Be '4.90'
    }

    It 'does nothing with -WhatIf or a missing file' {
        Invoke-KpEraseSysmon -ConfigPath 'C:\kp\minimal-config.xml' -SysmonExe 'Sysmon64.exe' -WhatIf | Out-Null
        Mock Test-Path { $false }
        { Invoke-KpEraseSysmon -ConfigPath 'C:\kp\minimal-config.xml' -SysmonExe 'Sysmon64.exe' } | Should -Throw '*not found*'
        Should -Invoke Invoke-LabNative -Times 0 -Exactly
    }

    It 'revert re-applies the approved configuration and waits for its hash' {
        Mock Get-FileHash { [pscustomobject]@{ Hash = 'ABC123' } }
        Mock Get-WinEvent { [pscustomobject]@{ Message = 'Configuration file hash: SHA256=ABC123' } }
        $result = Invoke-KpEraseSysmonRevert -ConfigPath 'C:\lab\sysmon-config.xml' -SysmonExe 'Sysmon64.exe' -TimeoutSeconds 3
        $result.Reverted | Should -BeTrue
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $ArgumentList[1] -eq 'C:\lab\sysmon-config.xml' }
    }

    It 'revert throws when the hash never shows up' {
        Mock Get-FileHash { [pscustomobject]@{ Hash = 'ABC123' } }
        Mock Get-WinEvent { [pscustomobject]@{ Message = 'SHA256=FFFF' } }
        { Invoke-KpEraseSysmonRevert -ConfigPath 'C:\lab\sysmon-config.xml' -SysmonExe 'Sysmon64.exe' -TimeoutSeconds 2 } | Should -Throw '*Revert failed*'
    }
}

Describe 'KP-SILENCE-DNS' {
    BeforeEach {
        Register-LabSafetyMock
        Mock Assert-LabHost { }
        Mock Resolve-DnsName { }
        Mock Test-Path { $true }
        Mock Test-Path { $false } -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' }
    }

    It 'backs up hosts, appends marked sinkhole lines and flushes DNS' {
        $result = Invoke-KpSilenceDnsSinkhole -Domain 'wdcp.microsoft.com', 'eu-v20.events.data.microsoft.com' -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak'
        $result.Domains.Count | Should -Be 2
        Should -Invoke Copy-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\etc\hosts' -and $Destination -eq 'C:\bk\hosts.bak' }
        Should -Invoke Add-Content -Times 1 -Exactly -ParameterFilter {
            $Path -eq 'C:\etc\hosts' -and @($Value).Count -eq 2 -and $Value[0] -eq '0.0.0.0 wdcp.microsoft.com # daredevil-kingpin KP-SILENCE-DNS'
        }
        Should -Invoke Invoke-LabNative -Times 1 -Exactly -ParameterFilter { $FilePath -eq 'ipconfig.exe' }
        Should -Invoke Resolve-DnsName -Times 2 -Exactly
    }

    It 'refuses an earlier backup, bad names and -WhatIf' {
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' }
        { Invoke-KpSilenceDnsSinkhole -Domain 'wdcp.microsoft.com' -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak' } | Should -Throw '*run revert.ps1 first*'
        Mock Test-Path { $false } -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' }
        { Invoke-KpSilenceDnsSinkhole -Domain 'evil.com; rm' -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak' } | Should -Throw
        Invoke-KpSilenceDnsSinkhole -Domain 'wdcp.microsoft.com' -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak' -WhatIf | Out-Null
        Should -Invoke Add-Content -Times 0 -Exactly
    }

    It 'revert restores the backup and verifies no marker is left' {
        Mock Test-Path { $true } -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' }
        Mock Get-Content { '127.0.0.1 localhost' }
        $result = Invoke-KpSilenceDnsSinkholeRevert -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak'
        $result.FromBackup | Should -BeTrue
        Should -Invoke Copy-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' -and $Destination -eq 'C:\etc\hosts' }
        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\bk\hosts.bak' }
    }

    It 'revert strips marked lines without a backup, and throws if any survive' {
        Mock Get-Content { '127.0.0.1 localhost'; '0.0.0.0 wdcp.microsoft.com # daredevil-kingpin KP-SILENCE-DNS' }
        { Invoke-KpSilenceDnsSinkholeRevert -HostsPath 'C:\etc\hosts' -BackupPath 'C:\bk\hosts.bak' } | Should -Throw '*Revert failed*'
        Should -Invoke Set-Content -Times 1 -Exactly -ParameterFilter {
            $Path -eq 'C:\etc\hosts' -and @($Value).Count -eq 1 -and $Value[0] -eq '127.0.0.1 localhost'
        }
    }
}
