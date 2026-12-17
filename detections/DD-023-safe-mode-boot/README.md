# DD-023 Safe mode boot configured

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | kill |
| Severity | high |
| ATT&CK | [T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/), [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |
| Data | Process starts (`DeviceProcessEvents`, Sysmon 1, 4688); `DeviceRegistryEvents`, Sysmon 12/13 |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`): the bcdedit signal |
| Kingpin | `KP-KILL-SAFEBOOT`, a script (offline proof: `safe_mode_boot`) |

## What it detects

The next boot is set to safe mode, or a service is registered to start in safe mode.

| Signal | Confidence |
|---|---|
| `bcdedit ... /set ... safeboot` (not `/deletevalue`) | 0.90 |
| A key created under `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal` or `\Network` by anything but the Windows installers | 0.75 (medium) |
| Both in one burst | 0.95 |

## Why it matters

Most security agents do not load in safe mode. Ransomware families (REvil, Snatch,
AvosLocker and others) set safe boot, register themselves under `SafeBoot` so they still run,
and reboot into a host with no EDR. MITRE ATT&CK v20 lists it as
[T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/). Nothing in v1 watched it:
the EDR goes quiet after the reboot and Heartbeat sees a "reboot".

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| An admin clears the setting (`bcdedit /deletevalue {current} safeboot`) | a revert | `bcdedit_revert` |
| A normal week | no safe boot | `baseline` |

Support staff booting a machine into safe mode for repair fires; that is worth a ticket reference anyway.

## Triage

1. Who ran bcdedit, and is a reboot pending? If so, revert before it happens:
   `bcdedit /deletevalue {current} safeboot`.
2. Which service was added under `SafeBoot`? That service is the payload.
3. If the host already rebooted, expect EDR silence (DD-002) for the safe-mode period.

## To verify

- Sysmon 12 `EventType` value for key creation (`CreateKey`) as collected through AMA.
- Which Windows components legitimately create `SafeBoot` keys (installers are excluded).
