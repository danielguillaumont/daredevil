# DD-012 Event channel or ETW provider went quiet

| | |
|---|---|
| Module | Heartbeat (per channel) |
| Family | erase |
| Severity | medium |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1685.001 Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/) |
| Data | `SecurityEvent`, `Event` (System, Application, Defender Operational, PowerShell Operational, Sysmon via AMA) |
| Sigma | Not expressible: Sigma matches events and has no notion of a missing event or a baseline |
| Kingpin | `KP-ERASE-ETW` on WIN11-LAB-02 (offline proof: `etw_quiet`, `svc_stop`) |

## What it detects

One Windows event channel goes far quieter than its own baseline for at least 30 minutes
while at least two other channels on the same host keep logging.

## Why it matters

Attackers don't have to clear a log (DD-009) or stop a service (DD-008) to blind a detection
pipeline. Disabling a single channel (`wevtutil sl <channel> /e:false`), stopping a collector,
or patching an ETW provider in memory makes the events that matter stop, with no event saying
so. PowerShell Operational (script block logging) and Defender Operational are favourite
targets because the rest of the log keeps looking healthy. DD-002 watches whole senses, so it
misses this; DD-012 watches each channel against itself.

## Logic

1. Count events per host, channel and 15-minute window, zero-filled.
2. Baseline and gap exactly as DD-002: same-slot p10 over 7 days, `count < max(p10 × 0.25, 1)`,
   only when `p10 ≥ 4`, at least 2 consecutive low windows, 48 h of history first.
3. Report the gap only if at least `heartbeat.min_other_channels` (2) other channels on the host
   logged in every gap window.

Thresholds live in `daredevil.example.yaml` under `heartbeat:`.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Normal week | Sparse channels (Application, Defender Operational) have `p10 < 4` and can't gap | `baseline` |
| Laptop asleep | Every channel goes quiet together | `laptop_sleep` |
| Reboot | Channels dip together for one window | `reboot_lag` |
| Sysmon restarted for an upgrade | One short dip, not two low windows | `service_restart` |
| Two normal days (sleep, VPN drop, patch reboots) | As above | `normal_48h` |

A channel that an admin deliberately turns off will alert. That is intended: record the change
and add a maintenance window, or stop collecting the channel in the DCR.

## Triage

1. Which channel went quiet, and when exactly? Compare with the channel's configuration:
   `wevtutil gl <channel>` (enabled, max size, retention).
2. Look for the change around the gap start: process creation of `wevtutil.exe`,
   `Set-ItemProperty` on `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels`,
   Group Policy changes, or tools known to patch ETW in memory.
3. Check DD-008 / DD-011 on the same host: a stopped Sysmon service shows up here too.
4. Re-enable the channel and treat the gap as a blind spot in the investigation timeline.

## Sentinel deployment notes

- Scheduled rule, every hour, 8-day look-back (Sentinel runs a rule that looks back 2 days or
  more at most hourly); the windows stay 15 minutes, so a lasting silence is raised up to an
  hour late. Incidents group by `Host` over 5 hours.
- Only channels collected by your data collection rule can be watched. A channel that isn't
  collected can't go quiet in Sentinel.

## To verify

- `// VERIFY-IN-LAB`: `EventLog` carries the channel name for AMA-collected `Event` rows,
  including Sysmon.
- Whether disabling a channel with `wevtutil sl /e:false` writes any event of its own on
  Windows 11 (if it does, a Tripwire rule can catch the change directly).
- Per-channel volumes on the lab hosts, to confirm `min_baseline_p10 = 4` suits sparse channels.
