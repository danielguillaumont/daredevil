<#
.SYNOPSIS
    One Daredevil canary beat: starts cmd.exe with DDCANARY-<yyyyMMddHHmm> in its command line.

.DESCRIPTION
    The beat is a known process start on a known schedule. Defender for Endpoint
    (DeviceProcessEvents), Sysmon (event 1) and Windows auditing (4688) must all report it.
    DD-027 alerts when Sysmon or 4688 report beats that the EDR does not: the EDR is up but
    blind to this host.

    The token is the beat's slot in UTC, rounded down to -IntervalMinutes, so every sense
    reports the same token for the same beat however late the task starts. The child process
    is "cmd.exe /c rem <token>": it does nothing and exits.

    Safe on any host: it changes nothing and needs no lab marker.

.PARAMETER Marker
    The marker DD-027 looks for (contradictions.canary_marker).

.PARAMETER IntervalMinutes
    The task's repetition interval (contradictions.canary_interval_minutes).

.EXAMPLE
    .\Invoke-DaredevilCanary.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^[A-Z][A-Z0-9]{3,15}$')]
    [string] $Marker = 'DDCANARY',
    [ValidateRange(1, 1440)]
    [int] $IntervalMinutes = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-DaredevilCanaryToken {
    <#
    .SYNOPSIS
        The canary token for the beat slot that holds -Now (UTC, rounded down to the interval).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Marker,
        [Parameter(Mandatory)][int] $IntervalMinutes,
        [datetime] $Now = [datetime]::UtcNow
    )
    $utc = $Now.ToUniversalTime()
    $slot = [math]::Floor(($utc.Hour * 60 + $utc.Minute) / $IntervalMinutes) * $IntervalMinutes
    $beat = $utc.Date.AddMinutes($slot)
    '{0}-{1}' -f $Marker, $beat.ToString('yyyyMMddHHmm', [cultureinfo]::InvariantCulture)
}

function Invoke-DaredevilCanary {
    <#
    .SYNOPSIS
        Starts the marked, do-nothing cmd.exe for the current beat and returns the token.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string] $Marker,
        [Parameter(Mandatory)][int] $IntervalMinutes,
        [datetime] $Now = [datetime]::UtcNow
    )
    $token = Get-DaredevilCanaryToken -Marker $Marker -IntervalMinutes $IntervalMinutes -Now $Now
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    if ($PSCmdlet.ShouldProcess($cmd, "start with /c rem $token")) {
        Start-Process -FilePath $cmd -ArgumentList '/c', 'rem', $token -WindowStyle Hidden -Wait
    }
    [pscustomobject]@{ Token = $token; Time = $Now.ToUniversalTime().ToString('o') }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-DaredevilCanary -Marker $Marker -IntervalMinutes $IntervalMinutes
}
