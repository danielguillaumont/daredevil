# KP-DECEIVE-TAG: the device tags itself daredevil-ignore

| | |
|---|---|
| Kind | script (built-in registry cmdlets) |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/), [T1112](https://attack.mitre.org/techniques/T1112/) |
| Proves | DD-014 |
| Host changes | `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\DeviceTagging`, value `Group` |

## What it emulates

Defender lets a device set its own tag through this registry value. In Daredevil v1 the tag
`daredevil-ignore` exempted a host from every detection, so an intruder with local admin
could switch Daredevil off for the host. Since v2 the tag does nothing but raise DD-014.

## Run

```powershell
.\emulate.ps1 -WhatIf     # show what would change
.\emulate.ps1             # lab VM only: Assert-LabHost refuses anything else
.\revert.ps1
```

`emulate.ps1` saves the current value to `%ProgramData%\Daredevil\kingpin\KP-DECEIVE-TAG.json`
first; `revert.ps1` puts it back (or removes the value when there was none) and checks it.

## Expected telemetry

- `DeviceRegistryEvents`: `RegistryValueSet` on the key, `RegistryValueName = Group`,
  `RegistryValueData = daredevil-ignore` (DD-014, registry signal).
- Sysmon 13 on the same key, when the lab Sysmon config logs it.
- Within about an hour, `daredevil-ignore` in `DeviceInfo` tags (DD-014, inventory signal).
  `// VERIFY-IN-LAB` which column.
