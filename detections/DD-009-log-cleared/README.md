# DD-009 Event log cleared

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | erase |
| Severity | high |
| ATT&CK | [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) |
| Data | `SecurityEvent` 1102, `Event` System 104, `DeviceProcessEvents` |
| Sigma | [`sigma.yml`](sigma.yml): two rules (Security 1102, System 104) |
| Kingpin | `KP-ERASE-LOG` (offline proof: `log_clear` fixture) |

## What it detects

A Windows event log being cleared:

- **Security 1102** "The audit log was cleared"
  ([Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)).
  Only the Security log writes this event.
- **System 104** from `Microsoft-Windows-Eventlog`: any other log (System, Application, Sysmon,
  PowerShell ...) was cleared. The event names the channel.

The Defender XDR variant catches the tools instead (`wevtutil cl`, `Clear-EventLog`), because
the event logs themselves are not in advanced hunting.

## Why it matters

Clearing logs destroys the host's own record of the intrusion, and adversaries do it routinely
before or after the noisy part of an operation (MITRE T1685.005). In a SIEM-forwarded estate
the events already shipped survive, but the clear itself is a strong signal that someone with
admin rights is covering tracks. The silence afterwards is what DD-002 and DD-012 listen for.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Normal week | No 1102 or 104 | `baseline` |
| Security log archived automatically when full | That is 1105, not 1102 | `log_rollover` |

Known residual false positives: admins clearing logs on lab, build or kiosk machines, and
imaging or sysprep workflows. Suppress those by host in config (`suppressions:` with an
owner, a reason and an expiry) rather than by user. A device tag can't suppress: the host
could set it itself (DD-014).

## Triage

1. Who cleared it (`SubjectUserName`) and from which logon session? Check 4624 for that
   logon ID to find the source host.
2. Which logs went? Security plus System plus Sysmon together looks like a cleanup script.
3. Pull what Sentinel already has for the host from the hour before the clear: the forwarded
   copy is your evidence now.
4. Look for other Tripwire hits on the host: clearing usually follows a disable (DD-005,
   DD-008, DD-010).

## Sentinel deployment notes

Deployed as a scheduled rule every 5 minutes over a 1-hour look-back. It also suits a
near-real-time (NRT) rule; the generated Bicep uses `Scheduled` because the Bicep type
definitions for `alertRules` don't yet list `NRT`.

## To verify

- `// VERIFY-IN-LAB`: whether `SubjectUserName` is populated for 1102 in `SecurityEvent`
  (the actor is under `UserData/LogFileCleared`).
- `// VERIFY-IN-LAB`: element names for 104's `UserData` in `Event.EventData` (`Channel`,
  `SubjectUserName`).
- That AMA forwards the 1102 written as the log is cleared (it is the first event in the new log).
