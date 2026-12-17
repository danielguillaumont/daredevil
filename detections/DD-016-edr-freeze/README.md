# DD-016 Security process frozen through WerFaultSecure (EDR-Freeze)

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | kill |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | `DeviceProcessEvents` (MDE P2); `Event`: Sysmon 1 via AMA; `SecurityEvent` 4688 |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`) |
| Kingpin | `KP-KILL-FREEZE`, a replay (offline proof: `edr_freeze`) |

## What it detects

`WerFaultSecure.exe` started with `/pid` and `/encfile` by a parent that is not one of
`blinding.werfault_parents` (`svchost.exe`, `wermgr.exe`, `WerFault.exe`,
`WerFaultSecure.exe`).

| Signal | Confidence |
|---|---|
| Parent outside Windows Error Reporting | 0.85 |
| ... and the parent runs from outside `C:\Windows\` | 0.95 |

## Why it matters

EDR-Freeze ([Zero Salarium, September 2025](https://www.zerosalarium.com/2025/09/EDR-Freeze-Puts-EDRs-Antivirus-Into-Coma.html),
[source](https://github.com/TwoSevenOneT/EDR-Freeze)) starts the signed Windows crash dumper
for protected processes against the EDR, then suspends the dumper while it holds the target
suspended. No driver, no kill, no service change: the agent stays installed and "healthy" in
the portal while it processes nothing. Tripwire rules that watch for service stops or driver
loads (DD-007, DD-008) never see it; Heartbeat (DD-002) only sees the silence afterwards.
This rule catches the start of the freeze.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A real crash of a protected process: `wermgr.exe` starts `WerFaultSecure.exe` | parent is Error Reporting | `wer_protected_crash` |
| A normal week | no `WerFaultSecure.exe` with these arguments | `baseline` |

## Triage

1. Which process started `WerFaultSecure.exe`, from which folder, as which account?
2. Which process ID did `/pid` name? Check it against the security product processes on the
   host (`MsSense.exe`, `MsMpEng.exe`, ...). A security product as target confirms the attack.
3. Is the host's EDR telemetry silent since (DD-002)? Kill the suspended `WerFaultSecure.exe`
   to release the target, then isolate the host from the portal (if the portal can still
   reach it) or the network.

## Sigma

The Sigma rule matches the same process start; `reference.py` adds the outside-`C:\Windows`
confidence boost, which Sigma cannot express as a confidence.

## To verify

- `// VERIFY-IN-LAB`: the exact argument spelling of the EDR-Freeze command line (the fixture
  uses `/pid` and `/encfile` from the published tool, not a lab capture).
- Whether a patched Windows still lets a non-protected parent start `WerFaultSecure.exe`
  against a protected process.
