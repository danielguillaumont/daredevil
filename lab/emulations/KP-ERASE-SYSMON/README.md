# KP-ERASE-SYSMON: load a near-empty Sysmon configuration

| | |
|---|---|
| Emulates | Blinding Sysmon without stopping it |
| ATT&CK | [T1562.006](https://attack.mitre.org/techniques/T1562/006/) Impair Defenses: Indicator Blocking |
| Proves | [DD-011](../../../detections/DD-011-sysmon-tampering/README.md) (and a Sysmon volume drop for DD-002) |
| Method | Sysmon's own `sysmon -c minimal-config.xml` |
| Revert | `sysmon -c lab/onboarding/sysmon-config.xml`, confirmed by a Sysmon 16 with its hash |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## What happens

1. `emulate.ps1` loads [`minimal-config.xml`](minimal-config.xml): every event type has an
   empty include list, so the service keeps running and heartbeating while recording nothing.
2. Expected telemetry: Sysmon **16** with a configuration hash the host has never reported →
   **DD-011**. The Sysmon channel volume then drops (DD-002 if it crosses the threshold).
3. `revert.ps1` re-applies the approved configuration and waits up to 30 s for a Sysmon 16
   whose message contains that file's SHA256.

## To verify

- What Sysmon 16 hashes (the file as given) and that the message shows `SHA256=<hash>`.
- That an all-empty include configuration is accepted by the lab's Sysmon version
  (schema 4.90).
