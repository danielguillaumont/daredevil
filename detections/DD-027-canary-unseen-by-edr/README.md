# DD-027 Canary unseen by the EDR (selective blinding)

| | |
|---|---|
| Module | Echolocation (contradiction) |
| Family | deceive, silence |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | `DeviceProcessEvents` (MDE P2); `Event`: Sysmon 1 via AMA; `SecurityEvent` 4688 |
| Needs | the canary task from [`deploy/canary`](../../deploy/canary/README.md) on each host |
| Sigma | none: the rule compares senses over time, which Sigma cannot express |
| Kingpin | `KP-DECEIVE-CANARY`, a replay (offline proof: `canary_blind`) |

## What it detects

The canary is a scheduled task that starts `cmd.exe /c rem DDCANARY-<yyyyMMddHHmm>` every
`contradictions.canary_interval_minutes` (15). It is a known event, on a known schedule, that
every process-start sense must report. A beat is **missed** when Sysmon or Security 4688
reported it, Defender for Endpoint did not, and it is older than
`contradictions.canary_tolerance_minutes` (30), so a late EDR row is not mistaken for a gap.

| Signal | Confidence |
|---|---|
| `canary_min_missed` (2) missed beats in a row, one witness sense | 0.75 |
| each extra missed beat, each extra witness | +0.05 (max 0.95) |

A beat that no sense saw (the host is off, the task did not run) is ignored: total silence is
DD-001's question. One beat seen by MDE ends the run.

## Why it matters

Heartbeat rules (DD-002, DD-026) count events, and a selectively blinded EDR keeps sending
plenty: device info, network, file events. What it stops sending is the one thing the attacker
cares about. Folder exclusions and EDR-Redir style bind-link redirects
([EDR-Redir, 2025](https://github.com/TwoSevenOneT/EDR-Redir))
and tampered sensor configuration all produce a sensor that looks healthy and reports less.
The only way to tell "nothing happened" from "the sensor no longer sees it" is to make
something happen on purpose and check who saw it. That is the canary.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Every sense sees every beat | MDE saw each beat | `canary_ok` |
| The host powers off mid-afternoon | no sense sees the later beats | `canary_off` |
| A normal week without the canary | no beats | `baseline` |

## Triage

1. Does MDE still report other process starts on the host? Look for any `DeviceProcessEvents`
   row since the first missed beat. None: the sensor is blind to process starts (check DD-002).
   Some: something is filtering this process path or the canary's account.
2. List Defender exclusions and process exclusions (DD-020, DD-021), bind links and filter
   drivers (DD-017), and recent changes to `MsSense` configuration.
3. Compare with the portal's sensor health (DD-029): a "healthy" sensor that misses canaries
   is the contradiction the attacker relies on.

## To verify

- `// VERIFY-IN-LAB`: that MDE records the canary's `cmd.exe` start on every beat. MDE caps
  some repetitive events per device; the lab must confirm a 15-minute scheduled `cmd.exe`
  is never dropped, or the canary needs a varying command line.
- Ingestion delay for `DeviceProcessEvents` in the lab workspace, to confirm 30 minutes of
  tolerance is enough (`daredevil lag` measures it).
