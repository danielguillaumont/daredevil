# KP-DECEIVE-RTP: disable Defender real-time protection

| | |
|---|---|
| Emulates | An attacker with local admin turning off Defender real-time protection |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| Proves | [DD-005](../../../detections/DD-005-rtp-disabled/README.md) |
| Method | Built-in `Set-MpPreference -DisableRealtimeMonitoring $true` |
| Revert | `revert.ps1` restores the saved value and verifies it; then the Hyper-V checkpoint is restored |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## Preconditions

- A marked lab VM (`WIN11-LAB-0x` with `HKLM\SOFTWARE\Daredevil\Lab = 1` or the `daredevil-lab`
  device tag) that is listed in `kingpin.allowed_hosts`.
- **Tamper Protection off** for the lab device. With it on, Defender blocks the change and
  logs 5013 instead. The script reports `Blocked = True`, and that run proves
  KP-DECEIVE-TAMPER / DD-006 rather than DD-005.

## What happens

1. `emulate.ps1` saves the current `DisableRealtimeMonitoring` value to
   `%ProgramData%\Daredevil\kingpin\KP-DECEIVE-RTP.json`.
2. It turns real-time protection off and checks `Get-MpComputerStatus` for up to 5 seconds.
3. Expected telemetry: Defender Operational **5001** ("Real-time Protection is disabled") and
   **5007** (configuration change: `DisableRealtimeMonitoring = 0x1`). With P2,
   `DeviceEvents` should also show the change.
4. Expected alert: **Daredevil DD-005 Defender real-time protection disabled** (`kingpin.yaml`).
5. `revert.ps1` restores the saved value, waits until `RealTimeProtectionEnabled` matches, and
   throws if it doesn't.

## Run (lab only)

```powershell
.\emulate.ps1 -WhatIf   # preview on the lab VM
uv run daredevil kingpin check --host WIN11-LAB-01 --technique KP-DECEIVE-RTP   # guard only
```

Kingpin's full run loop (checkpoint → emulate → wait for alert → revert → restore) lands
with `kingpin all` in Phase 3.

## Atomic Red Team

Atomic Red Team's T1562.001 folder (still filed under the pre-v18 ID; now T1685) has tests that disable Defender through `Set-MpPreference`. This custom
script is used instead so the previous value is saved and verified on revert.
