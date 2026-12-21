<#
.SYNOPSIS
    Shared helpers for Daredevil lab scripts: the lab-host guard and a single choke point for
    native executables.

.DESCRIPTION
    Dot-source this file from lab scripts. Kingpin sends it ahead of each emulate.ps1 /
    revert.ps1 when it runs them over PowerShell remoting, so the scripts stay self-contained
    on the target.

    Assert-LabHost refuses to continue unless the computer name matches the lab naming pattern
    and (unless -SkipMarker) the lab marker HKLM\SOFTWARE\Daredevil\Lab is set to 1
    (BUILD_PLAN 7.1). The MDE device tag 'daredevil-lab' is the cloud-side equivalent. It is a second
    line of defence: Kingpin's guard.py checks the allow-list and marker before connecting.
#>

Set-StrictMode -Version Latest

$script:LabNamePattern = '^(WIN11-LAB-0[0-9]|SRV22-LAB-0[0-9]|SRV22-LAB-DC)$'
$script:LabMarkerPath = 'HKLM:\SOFTWARE\Daredevil'
$script:LabMarkerName = 'Lab'
$script:LabMarkerValue = 1

function Test-LabHostName {
    <#
    .SYNOPSIS
        True when a computer name matches the Daredevil lab naming pattern.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string] $ComputerName)
    return $ComputerName.ToUpperInvariant() -match $script:LabNamePattern
}

function Get-LabMarker {
    <#
    .SYNOPSIS
        Reads the lab marker value (HKLM\SOFTWARE\Daredevil\Lab). Returns $null when absent.
    #>
    [CmdletBinding()]
    param()
    $item = Get-ItemProperty -Path $script:LabMarkerPath -Name $script:LabMarkerName -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$script:LabMarkerName
}

function Assert-LabHost {
    <#
    .SYNOPSIS
        Throws unless this machine is a Daredevil lab host.
    .PARAMETER SkipMarker
        Only check the name (used by Set-LabMarker.ps1, which creates the marker).
    #>
    [CmdletBinding()]
    param([switch] $SkipMarker)
    $name = $env:COMPUTERNAME
    if (-not (Test-LabHostName -ComputerName $name)) {
        throw "Refusing to run: '$name' is not a Daredevil lab host (expected WIN11-LAB-0x, SRV22-LAB-0x or SRV22-LAB-DC)."
    }
    if (-not $SkipMarker -and (Get-LabMarker) -ne $script:LabMarkerValue) {
        throw "Refusing to run: lab marker HKLM\SOFTWARE\Daredevil\Lab is not set to $script:LabMarkerValue on '$name'."
    }
}

function Invoke-LabNative {
    <#
    .SYNOPSIS
        Runs a native executable and throws on a non-zero exit code. Every native call in the
        lab scripts goes through here so tests can mock it in one place.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $FilePath,
        [string[]] $ArgumentList = @()
    )
    if (-not $PSCmdlet.ShouldProcess("$FilePath $($ArgumentList -join ' ')", 'Run')) { return }
    # Windows PowerShell 5.1 turns each redirected stderr line into an error record, and with
    # ErrorActionPreference 'Stop' the first one throws (Sysmon prints its banner on stderr).
    # The exit code is what decides failure here.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" }
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath exited with code $LASTEXITCODE`n$output"
    }
    return $output
}

function Write-LabLog {
    <#
    .SYNOPSIS
        Timestamped progress line for the operator.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Message)
    Write-Information -MessageData ('[{0:u}] {1}' -f (Get-Date).ToUniversalTime(), $Message) -InformationAction Continue
}
