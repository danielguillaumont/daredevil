# KP-ERASE-CMDLINE: command lines removed from process creation events

| | |
|---|---|
| Kind | **script** |
| ATT&CK | [T1685.001](https://attack.mitre.org/techniques/T1685/001/), [T1112](https://attack.mitre.org/techniques/T1112/) |
| Proves | DD-025 (medium: command-line signal) |
| Host changes | one registry value, saved and restored |

## What it does

`emulate.ps1` saves `ProcessCreationIncludeCmdLine_Enabled` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, then sets it to 0.
This is the mildest of DD-025's four signals and the only one safe to run on a lab VM: MiniNt
and a disabled EventLog service take effect at the next boot and stop all logging. Those two
are proven on public recordings instead ([recorded scorecard](../../../docs/scorecard-recorded.md))
and in the offline proof (`eventlog_registry_off`).

## Revert

`revert.ps1` restores the saved value, or removes it when there was none, and throws if the
result does not match.
