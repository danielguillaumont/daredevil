# DD-002 Per-source heartbeat gap

| | |
|---|---|
| Module | Heartbeat (hearing) |
| Family | kill / silence / deceive / erase |
| Severity | medium |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | Device* tables (MDE P2), `SecurityEvent`, `Event` (AMA), Sysmon via `Event` |
| Sigma | Not expressible: Sigma matches events and has no notion of a missing event or a baseline |
| Kingpin | `KP-KILL-SVC` (offline proof: `blinded_wfp` fixture) |

## What it detects

One host-local telemetry source (the EDR, the Windows event log or Sysmon) goes far quieter
than its own baseline for at least 30 minutes, while another host-local source on the same
machine keeps reporting.

## Why it matters

Every EDR-blinding technique ends the same way: the console stops hearing from the sensor.
EDRSilencer blocks the sensor's traffic with WFP filters ([Trend Micro,
2024](https://www.trendmicro.com/en_ca/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html)),
BYOVD killers terminate it, and log tampering stops the event log. The Defender portal then
shows the device as merely "inactive", which is the same status as a laptop in a backpack. Sentinel's own
[data connector health monitoring](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health)
watches connectors, not individual hosts. DD-002 watches each host against itself.

## Logic

1. Count events per host, sense and 15-minute window, zero-filled (no rows = silence).
2. Baseline each window on the previous 7 days in the same slot: weekday vs weekend, same hour
   of day. With fewer than 8 slot samples (or under 3 days of history), use all hours.
3. A window is **low** when `count < max(p10 × 0.25, 1)`, and only if `p10 ≥ 4`. A stream
   that is often silent at that time of day (a laptop at 07:45) is too sparse to judge.
4. Two or more consecutive low windows is a **gap**. A host needs 48 h of history first.
5. Report the gap only if another host-local sense was active in every gap window. When every
   sense goes quiet at once, the host is asleep, rebooting or offline.

All thresholds live in `daredevil.example.yaml` under `heartbeat:`. The reference
implementation is [`reference.py`](reference.py), built on `daredevil.senses.heartbeat`.

DD-002 deliberately ignores network, DNS and identity: those come from infrastructure, not
the host, and they go quiet whenever a laptop leaves the VPN. DD-001 (Echolocation) uses them
as *witnesses* instead.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Normal nights and weekends | Same-slot baseline; sparse slots are not eligible | `baseline` |
| Laptop asleep at an unusual time | Every host-local sense went quiet together | `laptop_sleep` |
| Reboot with a slow sensor start | One silent window is below `min_windows` | `reboot_lag` |
| One event channel disabled | The event log total barely moves; DD-012 covers channels | `etw_quiet` |

Known residual false positives: a sensor upgrade that restarts the agent for longer than 30
minutes, and hosts in planned maintenance (use `maintenance_windows`, or a per-host entry
under `suppressions` with an owner, a reason and an expiry; a `daredevil-ignore` device tag
no longer suppresses anything and raises DD-014 instead).

## Triage

1. Which source went quiet, and which kept reporting? A silent EDR with a live event log is
   the strongest signal. Check DD-001 for the same host.
2. Look for Tripwire hits on the host in the preceding hour (DD-003, DD-005, DD-008, DD-009,
   DD-011): they usually explain the silence.
3. Check the MDE device page: last seen time, sensor health, and recent agent updates.
4. If nothing explains it, treat the host as blind: contain through network and identity
   controls (switch port, NAC, Conditional Access), not through the EDR.

## Sentinel deployment notes

- Scheduled rule, every hour, 8-day look-back (Sentinel runs a rule that looks back 2 days or
  more at most hourly); the windows stay 15 minutes, so a lasting gap is raised up to an hour
  late. Group alerts by `Host` + `Sense` over
  24 h so one gap raises one incident.
- The rule re-evaluates the last two complete windows on every run; the reference
  implementation reports the gap once, from its true start.

## To verify

- `// VERIFY-IN-LAB`: Sysmon events arrive in `Event` with `Source == "Microsoft-Windows-Sysmon"`
  when collected through an AMA data collection rule.
- Host name formats: `DeviceName` (lower-case FQDN) vs `Computer` in `SecurityEvent` and `Event`.
  The query normalises both to the upper-case short name.
- Typical per-window volumes on the lab hosts, to confirm `min_baseline_p10 = 4` is a good floor.
