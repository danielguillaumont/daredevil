# KP-DECEIVE-RECON: Defender exclusions enumerated with reg query

| | |
|---|---|
| Kind | **script** |
| ATT&CK | [T1518.001](https://attack.mitre.org/techniques/T1518/001/) Security Software Discovery |
| Proves | DD-021 |
| Host changes | none (read-only) |

## What it does

`emulate.ps1` runs `reg.exe query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" /s`
through `Invoke-LabNative`. The process start of `reg.exe` with that command line is what
DD-021 matches. The offline proof (`exclusion_recon`) adds `MpCmdRun -CheckExclusion`.

## Revert

Nothing changes, so `revert.ps1` only logs. It exists because Kingpin refuses a technique
without one.
