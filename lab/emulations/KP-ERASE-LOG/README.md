# KP-ERASE-LOG: clear Windows event logs

| | |
|---|---|
| Emulates | An attacker clearing the Security and System logs to erase evidence |
| ATT&CK | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) Clear Windows Event Logs |
| Proves | [DD-009](../../../detections/DD-009-log-cleared/README.md) |
| Method | Built-in `wevtutil cl <log> /bu:<backup.evtx>` (back up and clear in one step) |
| Revert | `revert.ps1` confirms the logs are enabled and recording; the Hyper-V checkpoint restore brings back the original contents |
| Status | ✅ Run on SRV22-LAB-01 on 2026-12-22: DD-009 detected in 9.8 min ([scorecard](../../../docs/scorecard.md)) |

## Preconditions

- A marked, allow-listed lab VM (see `lab/README.md`).
- The Security channel forwarded by AMA (`SecurityEvent`) and System by the DCR (`Event`).

## What happens

1. `emulate.ps1` clears each log in `-LogName` (Security and System by default; only
   Security, System and Application are allowed). Each one is backed up first to
   `%ProgramData%\Daredevil\kingpin\KP-ERASE-LOG\<log>-<UTC stamp>.evtx`.
2. Expected telemetry: Security **1102** ("The audit log was cleared"), written as the first
   event of the fresh log, and System **104** for the System log.
3. Expected alert: **Daredevil DD-009 Event log cleared** (`kingpin.yaml`).
4. `revert.ps1` checks that each cleared log is enabled (re-enabling it if not) and that its
   backup exists, then Kingpin restores the VM checkpoint.

## Why revert can't "un-clear"

Windows has no API to re-insert events into a live channel. The pre-clear `.evtx` backups
preserve every event (open them with `Get-WinEvent -Path` or Event Viewer), and the checkpoint
restore puts the VM's logs back exactly as they were. Anything forwarded to Sentinel before
the clear is unaffected either way.

## Run (lab only)

```powershell
.\emulate.ps1 -WhatIf
uv run daredevil kingpin check --host WIN11-LAB-02 --technique KP-ERASE-LOG   # guard only
```

## Atomic Red Team

Atomic Red Team's T1070.001 (now T1685.005) test 1 ("Clear Logs") uses `wevtutil cl`. This custom script does the same
but adds the backup and a lab-host check.
