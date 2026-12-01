# DD-011 Sysmon tampering

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | erase |
| Severity | high |
| ATT&CK | [T1562.001](https://attack.mitre.org/techniques/T1562/001/), [T1562.006 Indicator Blocking](https://attack.mitre.org/techniques/T1562/006/) |
| Data | `Event`: Sysmon 4 and 16, System 1074/6006, via AMA |
| Sigma | [`sigma.yml`](sigma.yml) (`sysmon`): a noisier subset (no history comparison) |
| Kingpin | `KP-ERASE-SYSMON` (offline proof: `sysmon_config`; also fires in `svc_stop`) |

## What it detects

| Signal | Confidence |
|---|---|
| Sysmon 16 with a configuration hash this host has never reported, not approved, not a fleet roll-out | 0.85 |
| Sysmon 4 `Stopped`, not followed by `Started` within 5 min, not part of a shutdown | 0.85 |
| Both in the same burst | 0.95 |

"Never reported" compares with the host's Sysmon 16 history over `heartbeat.baseline_days`.
Sysmon logs event 16 when the configuration changes and also when it is re-applied, so the
history fills up on its own. A hash on `tripwire.fleet_min_hosts` hosts within
`fleet_window_minutes` is a roll-out. `tripwire.sysmon_config_hashes` pre-approves hashes.

## Why it matters

Uninstalling Sysmon is loud. Loading a near-empty configuration (`sysmon -c minimal.xml`) is
quieter: the service runs, the channel still heartbeats, and the events an investigator
needs (process creation, network, registry) disappear. Volume-based heartbeat (DD-002) may
catch the drop later; this rule catches the change when it happens.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Sysmon re-reporting its configuration every night | same hash as history | `baseline` |
| Sysmon upgraded in place | `Started` again within 5 min; same hash | `service_restart` |
| New configuration rolled out to all hosts | same hash on ≥ 3 hosts in 30 min | `sysmon_update` |

Residuals: a roll-out to fewer than three hosts (add its hash to `sysmon_config_hashes`), and
the first configuration a host ever reports (no history to compare with).

## Triage

1. Which process ran `sysmon -c` or `sysmon -u`? Sysmon 1 may be gone by then, so use 4688 or
   `DeviceProcessEvents`.
2. Get the configuration that is loaded now (`sysmon -c` with no argument prints it) and
   compare it with the approved one.
3. Re-apply the approved configuration and review the gap.

## Not covered

Writing the rules directly to the registry
(`HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters\Rules`) may not produce a 16.
Sysmon 13 on that key would catch it, if your configuration logs it (**VERIFY-IN-LAB**).

## To verify

- `// VERIFY-IN-LAB`: Sysmon 16's `ConfigurationFileHash` element and its `SHA256=…` format,
  and Sysmon 4's `State` element and values.
- Whether Sysmon logs 16 for an unchanged configuration on service start.
