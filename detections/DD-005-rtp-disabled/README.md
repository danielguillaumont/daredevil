# DD-005 Defender real-time protection disabled

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high (medium for fault-only signals) |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | `Event` (Defender Operational via AMA), `DeviceRegistryEvents`, `DeviceProcessEvents` |
| Sigma | [`sigma.yml`](sigma.yml) (`windefend` log source) |
| Kingpin | `KP-DECEIVE-RTP` (offline proof: `rtp_off` fixture) |

## What it detects

Defender Antivirus real-time protection, or one of its on-access components, being switched
off on a host:

| Signal | Source | Confidence |
|---|---|---|
| 5001 "Real-time protection is disabled" | Defender Operational | 0.95 |
| 5007 config change setting `DisableRealtimeMonitoring` (or a sibling switch) to `0x1` | Defender Operational | 0.90 |
| Same switch written as `1` | `DeviceRegistryEvents` (MDE) | 0.90 |
| 3002 real-time protection feature failed | Defender Operational | 0.60 |
| 5008 antimalware engine failed | Defender Operational | 0.50 |

Hits on the same host within 10 minutes (`tripwire.burst_minutes`) become one finding.

## Why it matters

Turning real-time protection off is the cheapest way to blind the antivirus half of Defender,
and the first step of many ransomware playbooks (`Set-MpPreference
-DisableRealtimeMonitoring $true`). [Tamper Protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection)
blocks it on managed devices (see DD-006 for the blocked attempt), but Tamper Protection is
often off on servers, on lab and build machines, and wherever a third-party tool manages
Defender. Event IDs follow Microsoft's
[Defender Antivirus event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

The event is local to the host. If the attacker then blinds the sensor, DD-002 and DD-001
pick up the silence that follows.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Routine Defender config changes (e.g. signature update interval) | 5007 is matched only for real-time switches set to 1 | `baseline` |
| An admin turning protection back on (`0x1 → 0x0`, event 5000) | Only switches going to 1 count | `rtp_restore` |

Known residual false positives: administrators troubleshooting Defender, and some third-party
AV installers that turn off Defender real-time protection before registering (DD-004 covers the
fake-AV variant of that).

## Triage

1. Who made the change? Look for `Set-MpPreference`, `reg.exe` or Group Policy in
   `DeviceProcessEvents` / Sysmon 1 around the alert time.
2. Is Tamper Protection on for this device? If it is and the change still went through,
   escalate: something bypassed it.
3. Check whether real-time protection came back on (5000, or a 5007 back to `0x0`).
4. Look at what ran next on the host: a disabled AV is usually followed by a payload.

## Tactic note

Mapped to ATT&CK v20.1: T1685 Disable or Modify Tools under the Defense Impairment tactic
(TA0112). It replaces T1562.001, which MITRE revoked when Defense Evasion was split into Stealth
and Defense Impairment. Sentinel's rule schema has no Defense Impairment tactic yet, so the
deployed rule carries DefenseEvasion / T1562 ([ADR 0010](../../docs/decisions/0010-attack-v20.md)).

## To verify

- `// VERIFY-IN-LAB`: the `EventLog` value for the Defender Operational channel in `Event`
  when collected by AMA, and that 5007's `New Value` is a named `Data` element in `EventData`.
- Whether `DeviceRegistryEvents` records writes made by `MsMpEng.exe` on behalf of
  `Set-MpPreference`, or only direct writes to the Policies key.
- 3002 wording varies between sources; confirm what the lab produces when real-time
  protection is forced to fail.
