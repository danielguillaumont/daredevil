<#
.SYNOPSIS
    Static analysis for every PowerShell script under lab/.

.DESCRIPTION
    Runs PSScriptAnalyzer with lab/PSScriptAnalyzerSettings.psd1 over lab/ and the deployable
    scripts in deploy/canary, and also checks that every emulation folder has both emulate.ps1
    and revert.ps1. Read-only: it never executes the
    scripts it inspects, so it is safe to run on a developer machine.

.EXAMPLE
    ./lab/tools/Invoke-LabLint.ps1
#>
[CmdletBinding()]
param(
    [string] $LabRoot = (Split-Path -Parent $PSScriptRoot),
    [string[]] $ExtraPaths = @(Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'deploy\canary')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$settings = Join-Path $LabRoot 'PSScriptAnalyzerSettings.psd1'
$findings = @(Invoke-ScriptAnalyzer -Path $LabRoot -Recurse -Settings $settings)
foreach ($extra in $ExtraPaths) {
    if (Test-Path $extra) { $findings += @(Invoke-ScriptAnalyzer -Path $extra -Recurse -Settings $settings) }
}

$problems = 0
foreach ($finding in $findings) {
    $where = '{0}:{1}' -f $finding.ScriptName, $finding.Line
    Write-Host ('[{0}] {1} {2}: {3}' -f $finding.Severity, $where, $finding.RuleName, $finding.Message)
    $problems++
}

$emulations = Join-Path $LabRoot 'emulations'
if (Test-Path $emulations) {
    foreach ($folder in Get-ChildItem -Path $emulations -Directory) {
        $isReplay = Test-Path (Join-Path $folder.FullName 'replay.jsonl')
        foreach ($required in 'emulate.ps1', 'revert.ps1', 'README.md') {
            if ($isReplay -and $required -ne 'README.md') { continue }
            if (-not (Test-Path (Join-Path $folder.FullName $required))) {
                Write-Host ('[Error] {0}: missing {1}' -f $folder.Name, $required)
                $problems++
            }
        }
    }
}

$scripts = @(Get-ChildItem -Path $LabRoot -Recurse -Filter '*.ps1').Count
if ($problems -gt 0) {
    Write-Host ('{0} problem(s) in {1} script(s).' -f $problems, $scripts)
    exit 1
}
Write-Host ('PSScriptAnalyzer clean: {0} script(s).' -f $scripts)
