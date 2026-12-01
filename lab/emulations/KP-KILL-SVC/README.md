# KP-KILL-SVC: disable and stop the Sysmon service

| | |
|---|---|
| Emulates | Killing a security telemetry service, the bluntest blinding technique |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) |
| Proves | [DD-008](../../../detections/DD-008-security-service-stopped/README.md), [DD-011](../../../detections/DD-011-sysmon-tampering/README.md), DD-002 |
| Method | Built-in `Set-Service -StartupType Disabled` then `Stop-Service -Force` |
| Revert | `revert.ps1` restores the saved start type, starts the service and checks it is running |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## Why Sysmon and not Defender

Defender's services are protected by Tamper Protection and run as protected processes, so
`Stop-Service WinDefend` fails even for an administrator. Attackers reach them with a
vulnerable driver instead (KP-KILL-DRIVER / DD-007, Phase 3). Sysmon and the Event Log
service have no such protection, which is why attackers stop them directly.

## What happens

1. `emulate.ps1` saves the start type to `%ProgramData%\Daredevil\kingpin\KP-KILL-SVC.json`,
   then disables and stops `Sysmon64`.
2. Expected telemetry: System **7040** (start type → disabled), Sysmon **4** (`Stopped`),
   System **7036** (stopped) → **DD-008** and **DD-011**; then the Sysmon channel goes
   silent while Security/System/EDR continue → **DD-002**.
3. `revert.ps1` puts the start type back (Automatic if the saved one was Disabled or missing),
   starts the service and waits up to 10 s for `Running`.

## To verify

- That Sysmon logs event 4 `Stopped` before the driver unloads.
