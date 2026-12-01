# DD-003 WFP filter targeting a security process

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | silence |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1686.003 Windows Host Firewall](https://attack.mitre.org/techniques/T1686/003/) |
| Data | `SecurityEvent` 5447 (and 5441), via AMA |
| Sigma | [`sigma.yml`](sigma.yml) (`security` log source) |
| Kingpin | `KP-SILENCE-WFP` (offline proof: `blinded_wfp` fixture) |

## What it detects

A Windows Filtering Platform (WFP) **block** filter whose conditions name a security binary
from [`security_products.yaml`](../../src/daredevil/data/security_products.yaml): the MDE
sensor (`MsSense.exe`, `SenseCncProxy.exe`, …), Defender Antivirus (`MsMpEng.exe`), Sysmon,
and the 54 EDR processes EDRSilencer targets.

| Signal | Source | Confidence |
|---|---|---|
| 5447 "A Windows Filtering Platform filter has been changed", Add + Block, security binary in `Conditions` | Security | 0.90 |
| More than one security binary blocked in the same burst | | +0.03 each (max +0.06) |
| Filter named `Custom Outbound Filter` (EDRSilencer's hard-coded name) | | +0.03 |
| 5441 (filter present at Base Filtering Engine start) with the same match | Security | as 5447 |

## Why it matters

[EDRSilencer](https://github.com/netero1010/EDRSilencer) and similar tools add WFP filters
at `ALE_AUTH_CONNECT` that block outbound traffic for EDR processes. Nothing is killed: the
sensor runs, but its telemetry and alerts never reach the cloud. Trend Micro
[documented it in the wild](https://www.trendmicro.com/en_ca/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html).
The console shows a device that has simply gone quiet, which is exactly what DD-002 (heartbeat
gap) and DD-001 (blinded host) catch next. DD-003 catches the moment it happens, from the
host's own Security log.

## Data requirements

5447 is logged by **Audit Other Policy Change Events** (success), according to
[Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5447).
That subcategory is off by default. `lab/onboarding/Set-LabAuditPolicy.ps1` turns it on;
in production, use the Advanced Audit Policy GPO.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Group Policy re-applying Windows Firewall rules | Permit filters, and the binaries are not security products | `baseline` |
| A security product upgrade re-adding filters for its own binaries | They are `Permit` filters | `edr_upgrade` |

Known residual: an administrator deliberately blocking a product's traffic (for example while
troubleshooting a proxy). That is still worth a look.

## Triage

1. Which process added the filter? 5447 carries `ProcessId` and `UserName`; join to process
   creation (Sysmon 1, 4688 or `DeviceProcessEvents`) on the host.
2. Is the filter persistent? A 5441 after a reboot means it survived and must be removed
   (`netsh wfp show filters` on the host, then delete by filter ID).
3. Check DD-002 / DD-001 for the same host: has the EDR gone silent since?
4. Contain through controls that do not depend on the blinded sensor: network isolation at
   the switch/firewall, or disable the account seen in `UserName`.

## Not covered

Filters added with the Windows Firewall cmdlets (`New-NetFirewallRule -Program … -Action Block`)
reach WFP through the firewall service. They should show up as 5447 too, but this is
**VERIFY-IN-LAB** (KP-SILENCE-WFP uses that path). Defender XDR has no 5447 equivalent in
advanced hunting, so there is no `defender.kql`.

## To verify

- `// VERIFY-IN-LAB`: whether `SecurityEvent` exposes `ChangeType`, `Action`, `FilterName`,
  `Conditions` as columns or only inside `EventData`, and their rendered values (`Add`,
  `Block`).
- 5441's field layout (its Learn page now returns 404); assumed to match 5447.
- That firewall-cmdlet block rules produce 5447 with the application path in `Conditions`.
