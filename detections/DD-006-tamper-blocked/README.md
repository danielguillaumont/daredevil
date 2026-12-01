# DD-006 Tamper Protection blocked a change

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) |
| Data | `Event` (Defender Operational 5013, via AMA), `DeviceEvents` (TamperingAttempt, MDE P2) |
| Sigma | [`sigma.yml`](sigma.yml) (`windefend`) |
| Kingpin | `KP-DECEIVE-TAMPER` (offline proof: `tamper_blocked`) |

## What it detects

[Tamper Protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection)
blocking a change to a protected Defender setting:

| Signal | Source | Confidence |
|---|---|---|
| 5013 "Tamper protection blocked a change to Microsoft Defender Antivirus" | Defender Operational | 0.90 |
| `TamperingAttempt` | `DeviceEvents` (MDE) | 0.85 |
| Both in the same burst | | +0.05 |

## Why it matters

The change failed, but the attempt is the signal: someone (or something) with admin rights on
the host tried to turn Defender off. That is usually an operator who already has a foothold and
is preparing a payload. When Tamper Protection holds, the attacker's next step is often a
different blinding technique (BYOVD, WFP silencing, fake AV), so this alert is an early warning
for DD-003, DD-004 and DD-007.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Normal week | no 5013 | `baseline` |
| A stale GPO/Intune profile trying to set a protected value | same setting blocked on ≥ 3 hosts (`tripwire.fleet_min_hosts`) within 30 minutes → policy conflict | `tp_policy_conflict` |

Residual risk: an attacker who pushes the change to many hosts at once (for example through
a compromised GPO) looks like a policy conflict. DD-005 still fires on any host where the
change *succeeds*, and a GPO change should be caught by directory auditing.

## Triage

1. Which setting was targeted, and by which process and account? (`DeviceEvents` initiating
   process, or Sysmon 1 / 4688 around the time.)
2. Is this the only host? A single host means a hands-on operator.
3. Look for other blinding attempts on the host within the hour (DD-003/004/007/008).
4. If an admin account was used, check where else it logged on.

## To verify

- `// VERIFY-IN-LAB`: the 5013 `EventData` element that names the blocked setting ("Value"
  assumed). Microsoft says only that the event states which setting was blocked.
- `TamperingAttempt` `AdditionalFields` keys (`Target`, `Status`, `TamperingAction`).
