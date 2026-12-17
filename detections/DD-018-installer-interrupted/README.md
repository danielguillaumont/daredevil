# DD-018 Security agent left stopped by an interrupted installer

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | kill |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) |
| Data | `Event`: System 7036; process starts from `DeviceProcessEvents`, Sysmon 1 or 4688 |
| Sigma | none: the rule needs a sequence and an absence over time, which Sigma cannot express |
| Kingpin | `KP-KILL-INSTALLER`, a replay (offline proof: `byoi`) |

## What it detects

On one host: a security service (from `security_products.yaml`) stops; an installer
(`blinding.installer_names`) started up to `install_lookback_minutes` (15) before; and the
product is not running again `install_return_minutes` (20) later.

| Signal | Confidence |
|---|---|
| Stop during an install, no return | 0.80 |
| ... and `taskkill` / `Stop-Process` aimed at the installer | 0.90 |

## Why it matters

[Aon Stroz Friedberg (2025), reported by BleepingComputer](https://www.bleepingcomputer.com/news/security/new-bring-your-own-installer-edr-bypass-used-in-ransomware-attack)
described "bring your own installer": a local administrator runs the security vendor's own
signed installer, which legitimately stops the running agent to replace it, and kills the
installer at that moment. Tamper protection never fires because the vendor's installer did
the stopping. DD-008 sees a service stop, but stops during upgrades are routine; this rule
adds the installer context and the missing return, which routine upgrades never have.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A real agent upgrade: the service is running again after 3 minutes | it came back | `agent_upgrade` |
| A normal week | no stop during an install | `baseline` |

A failed upgrade that leaves the agent stopped fires, correctly: the host is unprotected
whatever the cause.

## Triage

1. Who started the installer, from where, with which package (command line)?
2. Is the agent installed and running now? Reinstall it from your deployment tool.
3. Check the host's other findings: an attacker who did this wanted the EDR off for a reason.
4. Turn on the vendor's "local upgrade authorization" or equivalent where it exists.

## To verify

- `// VERIFY-IN-LAB`: 7036 `param1` is the display name; the KQL matches display names and
  `security_products.yaml` service names. Confirm on a Defender for Endpoint upgrade.
- How Defender for Endpoint's own installer (`md4ws.msi`) behaves when interrupted; the
  `byoi` fixture models the published pattern, not a lab capture.
