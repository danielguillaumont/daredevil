<#
.SYNOPSIS
    Safety net for Pester: mocks every system-changing command the lab scripts could reach.

.DESCRIPTION
    Call Register-LabSafetyMock in BeforeAll of every test file. Individual tests then
    override specific mocks and assert on calls. Nothing in lab/tests may ever reach a real
    Defender, firewall, service, registry, event log, audit policy, Hyper-V or remoting cmdlet.
#>

$script:DangerousCommands = @(
    # Defender and firewall
    'Set-MpPreference', 'Add-MpPreference', 'Remove-MpPreference',
    'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-NetFirewallRule',
    'Get-NetFirewallRule',
    # Services
    'Stop-Service', 'Start-Service', 'Set-Service', 'Restart-Service',
    # Registry and files
    'New-Item', 'Remove-Item', 'Copy-Item', 'Move-Item', 'Set-Content', 'Add-Content',
    'New-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty',
    # Hyper-V
    'New-VM', 'Start-VM', 'Stop-VM', 'Set-VMProcessor', 'Set-VMKeyProtector', 'Enable-VMTPM',
    'Add-VMDvdDrive', 'Set-VMFirmware', 'New-VMSwitch', 'Checkpoint-VM', 'Restore-VMSnapshot',
    'Remove-VMSnapshot',
    # Networking
    'New-NetIPAddress', 'New-NetNat',
    # Remoting and native executables
    'Invoke-Command', 'Invoke-LabNative',
    # Event logs
    'Clear-EventLog', 'Remove-EventLog', 'Limit-EventLog'
)

function Register-LabSafetyMock {
    foreach ($name in $script:DangerousCommands) {
        if (Get-Command $name -ErrorAction SilentlyContinue) {
            Mock $name { }
        }
    }
}
