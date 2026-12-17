# DD-017 Bind link API loaded by a non-system process

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1574 Hijack Execution Flow](https://attack.mitre.org/techniques/T1574/) |
| Data | `DeviceImageLoadEvents` (MDE P2); `Event`: Sysmon 7 via AMA |
| Sigma | [`sigma.yml`](sigma.yml) (`image_load`) |
| Kingpin | `KP-DECEIVE-BINDLINK`, a replay (offline proof: `bindlink_redirect`) |

## What it detects

`bindfltapi.dll` or `bindlink.dll` (`blinding.bindlink_dlls`) loaded into a process whose
image is outside `blinding.bindlink_allowed_dirs` (System32, SysWOW64).

| Signal | Confidence |
|---|---|
| Loading process outside the Windows system folders | 0.85 |
| ... in a user-writable folder (`Users`, `ProgramData`, `Temp`, `AppData`) | 0.90 |

## Why it matters

Windows 11 24H2 exposes bind links to administrators through
[`CreateBindLink`](https://learn.microsoft.com/en-us/windows/win32/api/bindlink/nf-bindlink-createbindlink).
In 2025 [EDR-Redir](https://github.com/TwoSevenOneT/EDR-Redir) showed that a bind link over a
security product's install or data folder makes the product read attacker-controlled files or
fail at its next start. The product's files, service and driver are untouched, so file
integrity and service-stop rules stay quiet. The API call is rare outside Windows itself,
which makes the library load a strong, cheap signal.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A Windows component in System32 uses bind links (containers, Windows Sandbox) | allowed folder | `bindlink_system` |
| A normal week | no load | `baseline` |

Third-party container or virtualisation software installed under `Program Files` fires.
Add its folder to `blinding.bindlink_allowed_dirs` after review.

## Triage

1. Which process, signed by whom (the Defender query joins the signer)?
2. Look for new directories that mirror a security product's path (for example under
   `C:\ProgramData\Microsoft\Windows Defender*`) created by the same process.
3. Restart the security service only after removing the bind link; reboot clears
   non-persistent bind links.

## To verify

- `// VERIFY-IN-LAB`: whether `DeviceImageLoadEvents` records `bindfltapi.dll` loads (MDE
  samples image loads); Sysmon needs an `ImageLoad` include rule for these DLLs.
- `// VERIFY-IN-LAB`: signer spelling for Windows components in `DeviceFileCertificateInfo`.
- Which Windows components load the bind link API on a normal 24H2 host (the
  `bindlink_system` fixture uses `vmcompute.exe` as a stand-in, not a lab capture).
