# DD-021 Defender exclusions enumerated

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | medium |
| ATT&CK | [T1518.001 Security Software Discovery](https://attack.mitre.org/techniques/T1518/001/) |
| Data | Process starts (`DeviceProcessEvents`, Sysmon 1, 4688) |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`) |
| Kingpin | `KP-DECEIVE-RECON`, a script (offline proof: `exclusion_recon`) |

## What it detects

A process reads Defender's exclusion list.

| Signal | Confidence |
|---|---|
| `MpCmdRun -CheckExclusion` (works without admin rights) | 0.85 |
| `reg query` of `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` | 0.80 |
| `Get-MpPreference` selecting `Exclusion*` properties | 0.70 |

Medium severity: discovery, not blinding.

## Why it matters

Exclusions are only useful to an intruder who knows them. Reading them is cheap and
quiet, and `MpCmdRun -CheckExclusion` answers "is this path excluded?" even for a standard
user ([command-line reference](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)).
On its own it is a medium alert; next to DD-020 or a payload landing in an excluded folder it
explains the story.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| An admin script reads Defender status (`Get-MpComputerStatus`) without the exclusion list | no exclusion read | `defender_status_check` |
| A normal week | no read | `baseline` |

Inventory and compliance tools that collect exclusions fire; suppress them per host with an owner and expiry.

## Triage

1. Who ran it, from which parent? A user session or a web server process is a red flag.
2. What came next on the host: new files in excluded paths, DD-020, other findings.

## To verify

- Whether `MpCmdRun -CheckExclusion` writes a Defender event of its own (none is used here).
