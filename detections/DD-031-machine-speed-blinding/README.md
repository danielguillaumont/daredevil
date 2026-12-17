# DD-031 Machine-speed blinding

| | |
|---|---|
| Module | Echolocation (correlation over Tripwire and Scent findings) |
| Family | kill, silence, deceive, erase |
| Severity | critical |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), plus the techniques of each move |
| Data | the same hunt's Tripwire and Scent findings; in Sentinel, Daredevil's own alerts in `SecurityAlert` |
| Sigma | none: a correlation of other rules |
| Kingpin | `KP-KILL-TEMPO`, a replay (offline proof: `machine_speed`) |

## What it detects

At least `correlation.machine_speed_min_moves` (3) **different** blinding detections on one
host whose first-seen times fit inside `correlation.machine_speed_seconds` (120). Each Tripwire
or Scent finding is one move: real-time protection off, an exclusion, an audit policy change, a
log clear, a stopped service, a vulnerable driver, a WFP filter and so on. Repeats of the same
detection count once.

| Signal | Confidence |
|---|---|
| 3 distinct moves inside the window | 0.80 |
| each extra move | +0.05 (max 0.95) |

## Why it matters

Each move on its own has a believable admin story, and each detection grades it on its own.
The tempo is what no admin has. In November 2025 Anthropic [reported an espionage campaign
orchestrated by an AI agent](https://www.anthropic.com/news/disrupting-AI-espionage) that made
thousands of requests, often several per second: intrusions now run at the speed of a tool,
and blinding the EDR is the first item on the checklist. Raising the tempo itself to critical
gets a human on the host while the attacker is still in the first minutes.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| The same four moves by hand, 20 minutes apart | no two-minute window holds three | `human_speed` |
| An admin adds an exclusion and tunes auditing in a minute | two moves, not three | `admin_pair` |
| A normal week | no moves | `baseline` |
| A hardening or deployment script that changes several controls at once | it *is* machine tempo: give it a maintenance window or a suppression with an owner and an expiry | none |

## Triage

1. Read the moves in order (the evidence lists them). Which account and process made them?
   Moves from one parent process within seconds confirm a script.
2. Treat the host as blind from the first move: contain through the network and identity
   (Verdict's containment list), not the EDR.
3. Look for the same tempo on other hosts in the same hour: an agent rarely stops at one.

## To verify

- `// VERIFY-IN-LAB`: the host entity in `SecurityAlert.Entities` for alerts from Daredevil's
  scheduled rules, and alert latency: three rules on 15-minute schedules raise their alerts
  minutes apart, so the Sentinel rule uses the alerts' `StartTime`, not `TimeGenerated`.
