<#
.SYNOPSIS
    Builds the Daredevil Azure lab: lab VMs, a Sentinel workspace with the Daredevil rules, and
    Defender for Endpoint through Defender for Servers. Run it on the operator's machine.

.DESCRIPTION
    Needs the Azure CLI signed in (`az login`) to the subscription the lab should use, and
    PowerShell 7. Steps, each skipped under -WhatIf:

      1. Resource group tagged purpose=daredevil-lab (every other lab script checks the tag).
      2. lab/azure/lab.bicep: the VMs, their network, and the Azure Monitor Agent. Only this
         machine's public IP can reach RDP and WinRM.
      3. Defender for Servers on the subscription (Plan 1 by default; its free trial covers the
         first 30 days), which onboards the VMs to Defender for Endpoint.
      4. deploy/main.bicep with a new workspace: Sentinel, the data collection rule associated
         with the VMs, and the analytics rules (disabled until the baseline has 48 hours).
      5. On each VM: WinRM over HTTPS (Enable-LabWinRM.ps1 through `az vm run-command`), then,
         over that session, the lab marker, the audit policy and, with -SysmonPath, Sysmon.

    The administrator password is generated here and saved for the current Windows user only
    (Export-Clixml, DPAPI) at -LabAccountFile; it is never printed or written to the repository.
    The script ends by printing the kingpin settings for daredevil.yaml.

    Defender for Servers is a subscription setting: it also covers any other servers in the
    subscription. Remove-DaredevilAzureLab.ps1 turns it back off.

.PARAMETER SysmonPath
    Folder on this machine holding Sysmon64.exe (downloaded from Microsoft Sysinternals by the
    operator; this script downloads nothing).

.EXAMPLE
    ./lab/azure/New-DaredevilAzureLab.ps1 -WhatIf
.EXAMPLE
    ./lab/azure/New-DaredevilAzureLab.ps1 -Location northcentralus -SysmonPath C:\Tools\Sysmon
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $ResourceGroup = 'rg-daredevil-lab',
    [string] $Location = 'northcentralus',
    [string[]] $VmNames = @('SRV22-LAB-01'),
    [string] $VmSize = 'Standard_B2als_v2',
    [string] $WorkspaceName = 'law-daredevil-lab',
    [ValidateSet('P1', 'P2', 'None')][string] $DefenderPlan = 'P1',
    [string] $OperatorIp,
    [string] $SysmonPath,
    [string] $AdminUsername = 'labadmin',
    [string] $LabAccountFile = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Daredevil\azure-lab-credential.xml')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not (Get-Command Test-LabHostName -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\tools\LabCommon.ps1')
}

function Invoke-LabAz {
    <#
    .SYNOPSIS
        Runs one Azure CLI command through the lab's native-command choke point.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]] $Arguments)
    if (-not $PSCmdlet.ShouldProcess("az $($Arguments[0..1] -join ' ')", 'Run')) { return }
    Invoke-LabNative -FilePath 'az' -ArgumentList ($Arguments + @('--only-show-errors')) -WhatIf:$false
}

function Invoke-LabSentinelDeployment {
    <#
    .SYNOPSIS
        Runs the Sentinel deployment, retrying only while a new workspace's tables are missing.
    .DESCRIPTION
        Azure creates SecurityEvent and Event some minutes after Sentinel onboarding reports
        success, and a data collection rule that names them is refused (InvalidOutputTable) until
        then. Template dependencies can't wait for that. Any other error is thrown at once.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string[]] $Arguments,
        [int] $MaxAttempts = 15,
        [int] $DelaySeconds = 60
    )
    if (-not $PSCmdlet.ShouldProcess('daredevil-sentinel', 'Deploy')) { return }
    foreach ($attempt in 1..$MaxAttempts) {
        try {
            Invoke-LabAz -Arguments $Arguments | Out-Null
            return
        }
        catch {
            if ("$_" -notmatch 'InvalidOutputTable' -or $attempt -eq $MaxAttempts) { throw }
            Write-LabLog "The new workspace's tables aren't ready; retry $attempt of $($MaxAttempts - 1) in $DelaySeconds s"
            Start-Sleep -Seconds $DelaySeconds
        }
    }
}

function Get-LabRandomPassword {
    <#
    .SYNOPSIS
        A random 24-character password meeting Azure's Windows complexity rules (each of upper,
        lower, digit and symbol, cryptographic randomness), built straight into a SecureString.
    #>
    [CmdletBinding()]
    [OutputType([securestring])]
    param()
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#%^*-_=+')
    $secret = [securestring]::new()
    foreach ($i in 0..23) {
        $set = $sets[$i % $sets.Count]
        $secret.AppendChar($set[[Security.Cryptography.RandomNumberGenerator]::GetInt32($set.Length)])
    }
    $secret.MakeReadOnly()
    return $secret
}

function Get-OperatorIp {
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $ip = (Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 15).ToString().Trim()
    if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "Could not work out this machine's public IP (got '$ip'); pass -OperatorIp." }
    return $ip
}

function Initialize-AzureLabVm {
    <#
    .SYNOPSIS
        Onboards one lab VM over WinRM HTTPS: lab marker, audit policy and optionally Sysmon.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $VmName,
        [Parameter(Mandatory)][string] $Address,
        [Parameter(Mandatory)][pscredential] $Credential,
        [string] $SysmonPath
    )
    if (-not $PSCmdlet.ShouldProcess($VmName, 'Lab marker, audit policy and Sysmon over WinRM')) { return }
    $labRoot = Split-Path -Parent $PSScriptRoot
    $option = New-PSSessionOption -SkipCACheck -SkipCNCheck
    $session = New-PSSession -ComputerName $Address -UseSSL -SessionOption $option -Credential $Credential
    try {
        $remoteName = Invoke-Command -Session $session -ScriptBlock { [Environment]::MachineName }
        if ($remoteName -ne $VmName) { throw "$Address answered as '$remoteName', not $VmName" }
        Invoke-Command -Session $session -ScriptBlock { New-Item -ItemType Directory -Force -Path 'C:\Daredevil\lab' | Out-Null }
        foreach ($folder in @('tools', 'onboarding')) {
            Copy-Item -ToSession $session -Path (Join-Path $labRoot $folder) -Destination 'C:\Daredevil\lab' -Recurse -Force
        }
        if ($SysmonPath) {
            Copy-Item -ToSession $session -Path $SysmonPath -Destination 'C:\Daredevil\Sysmon' -Recurse -Force
        }
        $withSysmon = [bool]$SysmonPath
        Invoke-Command -Session $session -ScriptBlock {
            Set-Location 'C:\Daredevil\lab'
            & .\onboarding\Set-LabMarker.ps1 -Confirm:$false
            & .\onboarding\Set-LabAuditPolicy.ps1 -Confirm:$false
            if ($using:withSysmon) { & .\onboarding\Install-LabSysmon.ps1 -SysmonPath 'C:\Daredevil\Sysmon' -Confirm:$false }
        }
        Write-LabLog "Onboarded $VmName ($Address)"
    }
    finally {
        Remove-PSSession $session
    }
}

function New-DaredevilAzureLab {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string] $ResourceGroup, [string] $Location, [string[]] $VmNames, [string] $VmSize,
        [string] $WorkspaceName, [string] $DefenderPlan, [string] $OperatorIp, [string] $SysmonPath,
        [string] $AdminUsername, [string] $LabAccountFile
    )
    foreach ($vm in $VmNames) {
        if (-not (Test-LabHostName -ComputerName $vm)) { throw "Refusing to build '$vm': not a Daredevil lab VM name." }
    }
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $account = Invoke-LabAz -Arguments @('account', 'show', '--query', '{name:name, id:id}', '-o', 'json') -WhatIf:$false | ConvertFrom-Json
    Write-LabLog "Subscription: $($account.name)"
    if (-not $OperatorIp) { $OperatorIp = Get-OperatorIp }
    Write-LabLog "Only $OperatorIp will reach RDP and WinRM"

    if ($PSCmdlet.ShouldProcess($ResourceGroup, "Create resource group in $Location")) {
        Invoke-LabAz -Arguments @('group', 'create', '-n', $ResourceGroup, '-l', $Location, '--tags', 'purpose=daredevil-lab', '-o', 'none') | Out-Null
    }

    if (Test-Path $LabAccountFile) {
        $credential = Import-Clixml -Path $LabAccountFile
    }
    else {
        $credential = [pscredential]::new($AdminUsername, (Get-LabRandomPassword))
    }

    $lab = $null
    if ($PSCmdlet.ShouldProcess($ResourceGroup, "Deploy lab VMs $($VmNames -join ', ') ($VmSize)")) {
        if (-not (Test-Path $LabAccountFile)) {
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LabAccountFile) | Out-Null
            $credential | Export-Clixml -Path $LabAccountFile
            Write-LabLog "Administrator credential saved for this Windows user at $LabAccountFile"
        }
        $params = @{
            vmNames       = @{ value = $VmNames }
            vmSize        = @{ value = $VmSize }
            adminUsername = @{ value = $credential.UserName }
            adminPassword = @{ value = $credential.GetNetworkCredential().Password }
            operatorIp    = @{ value = $OperatorIp }
        }
        $paramFile = New-TemporaryFile
        try {
            @{ '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'; contentVersion = '1.0.0.0'; parameters = $params } |
                ConvertTo-Json -Depth 5 | Set-Content -Path $paramFile -Encoding utf8
            $lab = Invoke-LabAz -Arguments @('deployment', 'group', 'create', '-g', $ResourceGroup, '-n', 'daredevil-lab',
                '-f', (Join-Path $PSScriptRoot 'lab.bicep'), '-p', "@$paramFile", '--query', 'properties.outputs', '-o', 'json') | ConvertFrom-Json
        }
        finally {
            Remove-Item -Path $paramFile -Force
        }
    }

    if ($DefenderPlan -ne 'None' -and $PSCmdlet.ShouldProcess("subscription $($account.name)", "Enable Defender for Servers $DefenderPlan")) {
        Invoke-LabAz -Arguments @('security', 'pricing', 'create', '-n', 'VirtualMachines', '--tier', 'standard', '--subplan', $DefenderPlan, '-o', 'none') | Out-Null
        Write-LabLog "Defender for Servers $DefenderPlan on; Remove-DaredevilAzureLab.ps1 turns it off"
    }

    if ($null -ne $lab -and $PSCmdlet.ShouldProcess($WorkspaceName, 'Deploy Sentinel workspace, DCR and Daredevil rules')) {
        # A parameters file, not inline JSON: Windows native-argument quoting strips the quotes
        # from an inline array, and az then fails to parse it.
        $sentinelParams = @{
            workspaceName   = @{ value = $WorkspaceName }
            createWorkspace = @{ value = $true }
            vmResourceIds   = @{ value = @($lab.vmResourceIds.value) }
        }
        $sentinelFile = New-TemporaryFile
        try {
            @{ '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'; contentVersion = '1.0.0.0'; parameters = $sentinelParams } |
                ConvertTo-Json -Depth 5 | Set-Content -Path $sentinelFile -Encoding utf8
            Invoke-LabSentinelDeployment -Arguments @('deployment', 'group', 'create', '-g', $ResourceGroup, '-n', 'daredevil-sentinel',
                '-f', (Join-Path $repo 'deploy\main.bicep'), '-p', "@$sentinelFile", '-o', 'none')
        }
        finally {
            Remove-Item -Path $sentinelFile -Force
        }
    }

    $addresses = @{}
    if ($null -ne $lab) {
        foreach ($entry in $lab.publicIps.value) {
            $addresses[$entry.host] = $entry.address
            if ($PSCmdlet.ShouldProcess($entry.host, 'Enable WinRM over HTTPS (az vm run-command)')) {
                Invoke-LabAz -Arguments @('vm', 'run-command', 'invoke', '-g', $ResourceGroup, '-n', $entry.host,
                    '--command-id', 'RunPowerShellScript', '--scripts', "@$(Join-Path $PSScriptRoot 'Enable-LabWinRM.ps1')", '-o', 'none') | Out-Null
            }
            Initialize-AzureLabVm -VmName $entry.host -Address $entry.address -Credential $credential -SysmonPath $SysmonPath
        }
    }

    $lines = @('kingpin:', "  allowed_hosts: [$($VmNames -join ', ')]", '  platform: azure',
        "  azure_resource_group: $ResourceGroup", '  skip_cert_check: true', '  addresses:')
    foreach ($key in $addresses.Keys) { $lines += "    ${key}: $($addresses[$key])" }
    Write-LabLog ("Add to daredevil.yaml:`n" + ($lines -join "`n"))
    Write-LabLog "Then set DAREDEVIL_LAB_USER=$($credential.UserName) and DAREDEVIL_LAB_PASSWORD from $LabAccountFile before kingpin runs."
}

if ($MyInvocation.InvocationName -ne '.') {
    New-DaredevilAzureLab -ResourceGroup $ResourceGroup -Location $Location -VmNames $VmNames -VmSize $VmSize `
        -WorkspaceName $WorkspaceName -DefenderPlan $DefenderPlan -OperatorIp $OperatorIp -SysmonPath $SysmonPath `
        -AdminUsername $AdminUsername -LabAccountFile $LabAccountFile
}
