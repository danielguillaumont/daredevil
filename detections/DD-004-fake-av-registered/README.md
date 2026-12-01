# DD-004 Fake AV registered in Security Center

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high (medium for a known product with no install seen and no Defender step-down) |
| ATT&CK | [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) |
| Data | `Event`: Application (SecurityCenter 15, MsiInstaller 11707/1033) and Defender Operational, via AMA |
| Sigma | [`sigma.yml`](sigma.yml): registration only (it can't express "no install") |
| Kingpin | `KP-DECEIVE-WSC`, a **replay** technique ([ADR 0003](../../docs/decisions/0003-wsc-replay.md)); offline proof: `wsc_fake` |

## What it detects

When another antivirus registers with Windows Security Center, Windows turns Defender
Antivirus off ([Defender compatibility](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility)).
Attackers abuse this with tools that register a **fake** AV through undocumented Security Center
interfaces. Defender steps down quietly, as designed, and no tampering alert fires.

DD-004 alerts when a non-Defender product reports `SECURITY_PRODUCT_STATE_ON`:

| Situation | Result |
|---|---|
| Product in the known list **and** a Windows Installer install of it in the previous 24 h | quiet |
| Known product, no install seen | medium (0.75) |
| Unknown product | high (0.80) |
| …and Defender steps down within 30 minutes (5001 / 5010 / 5012) | +0.15, high |

The known list is `wsc_known` in [`security_products.yaml`](../../src/daredevil/data/security_products.yaml).
Add your fleet's antivirus there.

## Why it matters

Deceiving the OS beats fighting the EDR. A fake registration needs no driver and kills no
process, and Defender's own events describe a normal hand-over. The only giveaway is that
nothing was installed. Note that the MDE EDR sensor keeps running when Defender Antivirus is
passive, so DD-001/DD-002 will *not* fire: this rule has to catch it.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Defender reporting itself healthy after boot | Defender names are ignored | `baseline` |
| A real AV installed through Windows Installer, then registered | known product + install seen | `av_install` |

Known residuals: AV installed by a non-MSI installer (add a software-inventory join, e.g.
`DeviceTvmSoftwareInventory`), and products missing from `wsc_known`.

## Triage

1. Which product? Is it in your software inventory, and is it licensed?
2. On the host: `Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct`
   lists registered products and their executable paths. A path in a user-writable folder
   is a strong signal.
3. Check `Get-MpComputerStatus` (`AMRunningMode`): is Defender passive now?
4. Re-enable protection by removing the fake product, then look at what ran while Defender was
   down.

## To verify

- `// VERIFY-IN-LAB`: Security Center event 15's source name, message and data layout in `Event`.
- Which Defender Operational events mark the switch to passive mode (5001/5010/5012 assumed).
- MsiInstaller 11707/1033 message wording, used to match the product name.
