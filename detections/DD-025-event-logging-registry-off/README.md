# DD-025 Event logging switched off through the registry

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | erase |
| Severity | high (medium for command-line logging alone) |
| ATT&CK | [T1685.001 Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/), [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |
| Data | `Event`: Sysmon 12/13 via AMA; `DeviceRegistryEvents` (MDE P2); `reg.exe` / `wevtutil` command lines from `DeviceProcessEvents`, Sysmon 1 or 4688 |
| Sigma | [`sigma.yml`](sigma.yml) (`registry_event`): MiniNt and the EventLog Start value |
| Kingpin | `KP-ERASE-CMDLINE`, a script (offline proof: `eventlog_registry_off`); recorded proof on OTRF data |

## What it detects

| Signal | Confidence |
|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Control\MiniNt` created | 0.95 |
| `Services\<svc>\Start` set to 4 (disabled) for a security or telemetry service, by anything but `services.exe` | 0.90 |
| `Services\EventLog\<channel>\File` pointed outside `\winevt\Logs\`, or `wevtutil set-log` (or `sl`) `/logfilename:` (or `/lfn:`) doing the same | 0.80 |
| `ProcessCreationIncludeCmdLine_Enabled` set to 0 | 0.75 (medium) |

## Why it matters

This detection came out of v4's recorded evidence. Running all 24 v3 detections over the
public [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) defense-evasion
recordings showed five attacks on Windows logging that **nothing fired on**:

- creating `Control\MiniNt` (Windows then behaves as if it were WinPE, and the Event Log
  service stops writing), with `reg.exe` and with a payload;
- disabling the EventLog service by writing its `Start` value directly: unlike
  `Set-Service`, this writes no System 7040, so DD-008 never saw it;
- redirecting the Security log to another file with `wevtutil set-log /logfilename:`;
- turning off command lines in process creation events.

All four leave the host looking normal at first: DD-012 (channel silenced) only sees the
silence once a baseline window has passed, and a redirected log keeps "logging".

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Windows writes the default log file path; `services.exe` sets EventLog to automatic | default path, normal start type | `eventlog_registry_routine` |
| A normal week | none of these writes | `baseline` |

`Set-Service -StartupType Disabled` on EventLog is written by `services.exe` and reported by
DD-008 (System 7040), not here.

## Triage

1. Which process wrote the key or value, as which account?
2. Undo it: delete `Control\MiniNt`, restore `EventLog\Start` to 2, restore the log path,
   set `ProcessCreationIncludeCmdLine_Enabled` back to 1. MiniNt and Start changes take full
   effect at the next boot, so act before one.
3. Treat the gap in the host's logs as an incident window; pull EDR telemetry for it.

## Recorded evidence

[`docs/scorecard-recorded.md`](../../docs/scorecard-recorded.md) lists the OTRF recordings
this detection fires on, pinned by URL and SHA-256 in
[`recorded/catalog.yaml`](../../recorded/catalog.yaml).

## To verify

- `// VERIFY-IN-LAB`: `DeviceRegistryEvents` spelling of `RegistryValueData` for DWORDs
  (`4` or `0x00000004`); the reference accepts both.
- Whether Windows 11 24H2 still honours `MiniNt` on a full install.
