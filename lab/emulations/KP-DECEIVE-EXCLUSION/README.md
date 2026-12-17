# KP-DECEIVE-EXCLUSION: Defender exclusion added for a lab folder

| | |
|---|---|
| Kind | **script** |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/), [T1112](https://attack.mitre.org/techniques/T1112/) |
| Proves | DD-020 |
| Host changes | one Defender path exclusion for an empty folder under `C:\DaredevilLab`, reverted |

## What it does

`emulate.ps1` creates `C:\DaredevilLab\excluded` (empty) and runs
`Add-MpPreference -ExclusionPath C:\DaredevilLab\excluded`. The path parameter only accepts
folders under `C:\DaredevilLab`, so the emulation can never exclude a real folder.

Defender logs Operational 5007 with the new key under `Exclusions\Paths`; DD-020 fires at
medium severity (a narrow exclusion). The offline proof (`exclusion_added`) uses
`C:\Users\Public`, a broad exclusion, to cover the high-severity path.

## Revert

`revert.ps1` runs `Remove-MpPreference -ExclusionPath`, checks `Get-MpPreference`, throws if
the exclusion is still listed, and deletes the folder.

## Safety

Lab host only (`Assert-LabHost`). `-WhatIf` changes nothing. Pester tests mock every
Defender cmdlet ([`lab/tests/BlindingEmulations.Tests.ps1`](../../tests/BlindingEmulations.Tests.ps1)).
