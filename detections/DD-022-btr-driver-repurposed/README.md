# DD-022 Defender boot-time removal list staged outside Defender

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | kill |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |
| Data | `Event`: Sysmon 15 and 13; `DeviceFileEvents`, `DeviceRegistryEvents` (MDE P2) |
| Sigma | [`sigma.yml`](sigma.yml) (`create_stream_hash`): the stream signal |
| Kingpin | `KP-KILL-BTR`, a replay (offline proof: `btr_staged`) |

## What it detects

Something other than Defender (`MsMpEng.exe`) or the Malicious Software Removal Tool
(`MRT.exe`), and other than the System process (PID 4), stages a boot-time removal list.

| Signal | Confidence |
|---|---|
| An alternate data stream ending `:changelist` is created | 0.90 |
| A service's `Args` registry value is set to data ending `:changelist` | 0.85 |
| Both in one burst | 0.95 |

## Why it matters

Defender's boot-time removal driver (`BTR.sys`) deletes the files listed in a
`:changelist` stream early in the next boot, before most security products start.
[Check Point Research (2026)](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
showed that an administrator can stage that list and have Microsoft's own signed driver
delete another vendor's agent, or parts of Defender, with no vulnerable driver at all. The
logic follows Elastic's published rule
([Potential Evasion via Boot Time Removal Tool](https://www.elastic.co/guide/en/security/current/potential-evasion-via-boot-time-removal-tool.html)).

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Defender writes its own removal list during a real remediation | `MsMpEng.exe` is a removal tool | `btr_defender_remediation` |
| A normal week | no list staged | `baseline` |

Elastic notes that legitimate Defender components may also match. The removal tools only count from their own folders (`MRT.exe` in System32, `MsMpEng.exe` under a `Windows Defender` folder), so a renamed copy elsewhere still fires.

## Triage

1. Read the `:changelist` stream: which files will be deleted at the next boot?
2. Do not reboot until the stream and the service `Args` value are removed.
3. Who wrote it (process, account)? Treat the host as compromised by a local admin.

## To verify

- `// VERIFY-IN-LAB`: whether `DeviceFileEvents` shows the stream name in `FileName`.
- The service name whose `Args` the driver reads; the rule matches any service for that reason.
- The `btr_staged` fixture models the published technique, not a lab capture.
