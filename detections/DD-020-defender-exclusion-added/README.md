# DD-020 Defender exclusion added

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |
| Data | `Event`: Defender Operational 5007; process starts (`DeviceProcessEvents`, Sysmon 1, 4688) |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`): the cmdlet only; 5007 parsing and grading stay in KQL |
| Kingpin | `KP-DECEIVE-EXCLUSION`, a script (offline proof: `exclusion_added`) |

## What it detects

An exclusion (path, extension, process or IP address) added to Microsoft Defender
Antivirus and not covered by `blinding.exclusion_allowed`.

| Signal | Confidence | Severity |
|---|---|---|
| Narrow exclusion (a specific application folder) | 0.75 | medium |
| Broad exclusion: a drive root, `Users`, `Temp`, `ProgramData`, `AppData`, an environment variable, or an executable/script extension | 0.90 | high |

Sources: 5007 `New Value` under `...\Windows Defender\Exclusions\<kind>\`, or
`Add-MpPreference` / `Set-MpPreference -Exclusion*` on a command line.

## Why it matters

An exclusion is the quietest way to blind Defender: the agent stays on, reports
healthy, and simply never scans one place. Ransomware operators routinely add exclusions
before dropping payloads, and DD-005 (real-time protection off) does not see it because
protection stays on. [Microsoft's exclusion guidance](https://learn.microsoft.com/en-us/defender-endpoint/defender-endpoint-antivirus-exclusions)
warns against exactly the broad exclusions this rule grades high.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| An exclusion is removed (the old value cleared, nothing added) | not an addition | `exclusion_removed` |
| A normal week | no new exclusion | `baseline` |

Exclusions your deployment adds on purpose (databases, backup agents) belong in `blinding.exclusion_allowed`.

## Triage

1. What was excluded, by which process and account?
2. List the files in the excluded path now, and any written since the exclusion appeared.
3. Remove the exclusion (`Remove-MpPreference`) and run a scan of that path.
4. With tamper protection on, local exclusions can be ignored when managed by Intune; check
   whether this one took effect.

## To verify

- `// VERIFY-IN-LAB`: the exact 5007 `New Value` format for each exclusion kind.
- `// VERIFY-IN-LAB`: whether `DeviceRegistryEvents` records Defender's own exclusion keys.
