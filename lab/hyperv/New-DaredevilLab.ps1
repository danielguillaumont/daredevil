<#
.SYNOPSIS
    Creates the Daredevil Hyper-V lab: an isolated NAT switch and the lab VMs.

.DESCRIPTION
    Run on a Windows 11 Pro / Server Hyper-V host, in an elevated PowerShell 7 session.
    Creates an internal switch with NAT (so VMs can reach Azure for MDE and AMA but are not
    bridged onto your LAN) and one Generation 2 VM per name, booting from the Windows ISO.
    Use -WhatIf first. Install Windows, then follow lab/README.md to onboard each VM.

.PARAMETER IsoPath
    Windows 11 (or Server 2022 for SRV22-LAB-DC) installation ISO.

.PARAMETER VmNames
    Which lab VMs to create. Names must match the lab pattern.

.PARAMETER VmRoot
    Folder for VM configuration and disks.

.EXAMPLE
    .\New-DaredevilLab.ps1 -IsoPath D:\iso\Win11_24H2.iso -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string] $IsoPath,
    [string[]] $VmNames = @('WIN11-LAB-01', 'WIN11-LAB-02'),
    [string] $VmRoot = 'C:\Hyper-V\Daredevil',
    [string] $SwitchName = 'Daredevil-Lab',
    [string] $NatPrefix = '10.20.0.0/24',
    [string] $GatewayIp = '10.20.0.1',
    [int64] $MemoryBytes = 4GB,
    [int64] $DiskBytes = 80GB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Test-LabHostName -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function New-DaredevilLabSwitch {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $SwitchName, [string] $NatPrefix, [string] $GatewayIp)
    if (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue) {
        Write-LabLog "Switch $SwitchName already exists"
        return
    }
    if ($PSCmdlet.ShouldProcess($SwitchName, 'Create internal switch with NAT')) {
        New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
        $adapter = Get-NetAdapter | Where-Object { $_.Name -like "*($SwitchName)*" } | Select-Object -First 1
        New-NetIPAddress -IPAddress $GatewayIp -PrefixLength ([int]($NatPrefix.Split('/')[1])) -InterfaceIndex $adapter.ifIndex | Out-Null
        New-NetNat -Name "$SwitchName-NAT" -InternalIPInterfaceAddressPrefix $NatPrefix | Out-Null
        Write-LabLog "Created switch $SwitchName ($NatPrefix via $GatewayIp)"
    }
}

function New-DaredevilLabVm {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $IsoPath,
        [string] $VmRoot, [string] $SwitchName, [int64] $MemoryBytes, [int64] $DiskBytes
    )
    if (-not (Test-LabHostName -ComputerName $Name)) {
        throw "Refusing to create '$Name': lab VM names must be WIN11-LAB-0x or SRV22-LAB-DC."
    }
    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
        Write-LabLog "VM $Name already exists"
        return
    }
    $vhd = Join-Path $VmRoot "$Name\$Name.vhdx"
    if ($PSCmdlet.ShouldProcess($Name, 'Create Generation 2 VM')) {
        New-VM -Name $Name -Generation 2 -MemoryStartupBytes $MemoryBytes -Path $VmRoot `
            -NewVHDPath $vhd -NewVHDSizeBytes $DiskBytes -SwitchName $SwitchName | Out-Null
        Set-VMProcessor -VMName $Name -Count 2
        Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
        Enable-VMTPM -VMName $Name
        Add-VMDvdDrive -VMName $Name -Path $IsoPath
        $dvd = Get-VMDvdDrive -VMName $Name
        Set-VMFirmware -VMName $Name -FirstBootDevice $dvd
        Write-LabLog "Created $Name; start it and install Windows from $IsoPath"
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not (Test-Path $IsoPath)) { throw "ISO not found: $IsoPath" }
    New-DaredevilLabSwitch -SwitchName $SwitchName -NatPrefix $NatPrefix -GatewayIp $GatewayIp
    foreach ($name in $VmNames) {
        New-DaredevilLabVm -Name $name -IsoPath $IsoPath -VmRoot $VmRoot -SwitchName $SwitchName `
            -MemoryBytes $MemoryBytes -DiskBytes $DiskBytes
    }
}
