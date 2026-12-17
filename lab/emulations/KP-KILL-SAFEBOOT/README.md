# KP-KILL-SAFEBOOT: next boot set to safe mode (no reboot)

| | |
|---|---|
| Kind | **script** |
| ATT&CK | [T1688](https://attack.mitre.org/techniques/T1688/) Safe Mode Boot, [T1112](https://attack.mitre.org/techniques/T1112/) |
| Proves | DD-023 |
| Host changes | `safeboot network` on the current boot entry, reverted before any reboot |

## What it does

`emulate.ps1` checks that `safeboot` is not already set (it refuses otherwise, so revert can
never remove someone else's setting), then runs `bcdedit /set {current} safeboot network`.
It never reboots: the detection needs only the bcdedit process start. The offline proof
(`safe_mode_boot`) also registers a service under `SafeBoot\Network`, which the lab
emulation leaves out.

## Revert

`revert.ps1` runs `bcdedit /deletevalue {current} safeboot` and verifies with
`bcdedit /enum {current}`. If the VM reboots before revert, it starts in safe mode with
network: run revert there, or restore the Hyper-V checkpoint Kingpin takes before each run.
