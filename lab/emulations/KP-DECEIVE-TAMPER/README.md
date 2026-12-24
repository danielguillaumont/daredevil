# KP-DECEIVE-TAMPER: blocked attempt to disable Defender

| | |
|---|---|
| Emulates | An admin-level attacker trying to switch off real-time protection, stopped by Tamper Protection |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| Proves | [DD-006](../../../detections/DD-006-tamper-blocked/README.md) |
| Method | Built-in `Set-MpPreference -DisableRealtimeMonitoring $true` with Tamper Protection on |
| Revert | `revert.ps1` confirms real-time protection is on (and restores it if needed) |
| Status | ✅ Run on SRV22-LAB-01 on 2026-12-22: DD-006 detected in 10.3 min ([scorecard](../../../docs/scorecard.md)) |

## Preconditions

- Tamper Protection **on** for the lab device (Defender portal → Settings → Endpoints →
  Advanced features, or the Windows Security app). The script checks
  `(Get-MpComputerStatus).IsTamperProtected` and refuses to run otherwise.
- KP-DECEIVE-RTP needs the opposite (Tamper Protection off), so run the two in separate
  passes or on different lab VMs.

## What happens

1. `emulate.ps1` calls `Set-MpPreference -DisableRealtimeMonitoring $true`.
2. Tamper Protection blocks it. Expected telemetry: Defender Operational **5013** ("Tamper
   protection blocked a change to Microsoft Defender Antivirus") and MDE `DeviceEvents`
   `TamperingAttempt` → **DD-006**.
3. `emulate.ps1` reports `Blocked = $true` when real-time protection is still on.
4. `revert.ps1` checks real-time protection; nothing should need restoring.

## To verify

- The 5013 field that names the blocked setting (see DD-006 "To verify").
- Whether `Set-MpPreference` raises an error or silently returns when blocked.
