# DD-024 Defender security intelligence updates frozen

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | silence |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | Process starts (`DeviceProcessEvents`, Sysmon 1, 4688); `Event`: Defender Operational 5007, 2001 |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`): the MpCmdRun signal |
| Kingpin | `KP-SILENCE-UPDATES`, a replay (offline proof: `updates_frozen`) |

## What it detects

Defender's security intelligence is removed, its update settings change, or updates
keep failing.

| Signal | Confidence | Severity |
|---|---|---|
| `MpCmdRun -RemoveDefinitions` | 0.90 | high |
| 5007: a `Disable*` setting under `Signature Updates` switched on | 0.80 | high |
| At least `blinding.update_failures_min` (3) Defender 2001 update failures in the window | 0.60 | medium |

## Why it matters

An agent that cannot update still reports healthy while it falls further behind new
malware. [Anthropic's September 2026 threat intelligence report](https://anthropic.com/threat-intelligence-report-september-2026)
describes an AI-assisted operator who froze security updates on targets before acting.
Freezing updates is slower than killing the agent, but nothing in the portal turns red.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A laptop off the network fails one update | below the failure threshold | `update_failure_offline` |
| The platform team changes the update interval (in the baseline week) | not a `Disable*` setting | `baseline` |
| A normal week | no removal, no failures | `baseline` |

Microsoft documents `-RemoveDefinitions` for rolling back a faulty update; support staff doing that fire, with a ticket to match.

## Triage

1. Who ran MpCmdRun, or which setting changed, from which process?
2. Check the intelligence version now (`Get-MpComputerStatus`) and force an update.
3. Look for blocked update traffic (firewall, proxy, hosts file: DD-013).

## To verify

- `// VERIFY-IN-LAB`: which update settings Defender reports in 5007, and the key spelling.
- Defender 2001 field names; the rule only counts events.
