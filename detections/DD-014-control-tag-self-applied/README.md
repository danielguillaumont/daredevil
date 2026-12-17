# DD-014 Daredevil control tag set on a host

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1112 Modify Registry](https://attack.mitre.org/techniques/T1112/) |
| Data | `DeviceRegistryEvents` (MDE P2); `Event`: Sysmon 13 via AMA; `DeviceInfo` |
| Sigma | [`sigma.yml`](sigma.yml) (`registry_set`): the registry signal only |
| Kingpin | `KP-DECEIVE-TAG` (offline proof: `ignore_tag_self`) |

## What it detects

A host gains a Daredevil control tag: `daredevil-ignore` (`ignore_tag`), or the Kingpin lab
marker `daredevil-lab` (`kingpin.lab_marker`).

| Signal | Confidence |
|---|---|
| A process on the host writes a control tag to `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\DeviceTagging` value `Group` | 0.90 |
| `daredevil-ignore` appears in `DeviceInfo` tags, and the host's earlier rows did not have it | 0.80 |
| `daredevil-ignore` was on the host for its whole history (medium severity) | 0.60 |

## Why it matters

Daredevil v1 skipped every host tagged `daredevil-ignore`, and read the tag from Defender's
device inventory. Defender lets a device set its own tag through the registry value above
([Microsoft: create and manage device tags](https://learn.microsoft.com/en-us/defender-endpoint/machine-tags)).
Every attack Daredevil covers needs local admin, so the attacker it hunts could exempt the
host from Daredevil with one `reg add`. The same tag could satisfy the Kingpin guard's lab
marker. This was the most serious finding of the [v1 review](../../docs/critique-v1.md).

Since v2:

- tags never suppress anything; suppressions live in config only, with an owner, a reason
  and an expiry (`suppressions:` in `daredevil.yaml`);
- the Kingpin guard needs the registry marker (`kingpin.require_registry_marker: true`);
- this detection reports a control tag wherever it shows up.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Intune or GPO sets an ordinary tag (`finance-laptops`) | not a control tag | `device_tag_routine` |
| Lab VMs carry `daredevil-lab` from the portal all week | the lab marker only counts as a registry write | `baseline` |

A lab build script that writes `daredevil-lab` from the device fires on lab hosts. That is
the expected, reviewed exception: suppress it per host in config, with an expiry.

## Triage

1. Which process and account wrote the value (`InitiatingProcessFileName`,
   `InitiatingProcessAccountName`)? Software deployment agents are expected; `reg.exe`,
   `powershell.exe` or an unknown binary are not.
2. Look at the host's other Daredevil findings around the same time: self-tagging comes
   right before blinding.
3. Remove the registry value, and check who has rights to set device tags in the portal.

## To verify

- `// VERIFY-IN-LAB`: which `DeviceInfo` column carries registry-set tags
  (`DeviceManualTags` or `DeviceDynamicTags`), and how long the tag takes to appear.
- Sysmon 13 `TargetObject` spelling for the policy key when collected through AMA.
