<#
.SYNOPSIS
    Turns on WinRM over HTTPS (5986) on an Azure lab VM. Sent by New-DaredevilAzureLab.ps1
    through `az vm run-command`, so it runs as SYSTEM in Windows PowerShell 5.1 on the VM.

.DESCRIPTION
    Creates a self-signed certificate for the computer name, an HTTPS listener and a Windows
    Firewall rule for 5986. The network security group already limits 5986 to the operator's IP.
    Refuses to run unless the computer name matches the lab naming pattern. Safe to run twice.
#>
[CmdletBinding(SupportsShouldProcess)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$name = $env:COMPUTERNAME
if ($name.ToUpperInvariant() -notmatch '^(WIN11-LAB-0[0-9]|SRV22-LAB-0[0-9]|SRV22-LAB-DC)$') {
    throw "Refusing to run: '$name' is not a Daredevil lab host."
}
$existing = Get-ChildItem -Path WSMan:\localhost\Listener |
    Where-Object { $_.Keys -contains 'Transport=HTTPS' }
if ($existing) {
    Write-Output "HTTPS listener already present on $name"
    return
}
if ($PSCmdlet.ShouldProcess($name, 'Create self-signed certificate, WinRM HTTPS listener and firewall rule')) {
    $cert = New-SelfSignedCertificate -DnsName $name -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddMonths(6)
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
    New-NetFirewallRule -DisplayName 'WinRM HTTPS (Daredevil lab)' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow | Out-Null
    Write-Output "HTTPS listener created on $name (certificate $($cert.Thumbprint))"
}
