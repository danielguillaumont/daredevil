# DD-019 Unapproved security agent appeared

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/) |
| Data | Process starts (`DeviceProcessEvents`, Sysmon 1, 4688); `Event`: System 7045 |
| Sigma | [`sigma.yml`](sigma.yml) (`process_creation`): binaries of products you do not run (edit the list) |
| Kingpin | `KP-DECEIVE-ROGUEEDR`, a replay (offline proof: `rogue_edr`) |

## What it detects

A binary or service of a product listed in `security_products.yaml` whose id is **not**
in `blinding.approved_products` (default `mde`, `mdav`, `sysmon`) appears on a host.

| Signal | Confidence |
|---|---|
| A process start of the product's binary | 0.80 |
| System 7045: a service installed whose name or image path belongs to the product | 0.80 |
| Both in one burst | 0.90 |

## Why it matters

[Akamai (August 2026)](https://www.akamai.com/blog/security-research/2026/aug/bring-your-own-edr-turn-commercial-edr-trojan-horse)
showed attackers installing a commercial EDR under their own tenant: a signed, allow-listed
agent with kernel visibility that they control remotely, and that can quarantine or block
the organisation's real agent. Every allow-list trusts it. The real agent's portal still says
"healthy" until it is removed or starved. Daredevil already knows every security product's
binaries and services (`security_products.yaml`), so a product that should not be there is
cheap to spot.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| An approved product (Sysmon) is updated and restarts | approved product | `approved_agent` |
| A normal week | no unapproved product | `baseline` |

A product evaluation or a merger brings a second agent on purpose: add its id to `approved_products` for the hosts in scope, or a time-boxed suppression.

## Triage

1. Who installed it (7045 account, parent process), from which package and folder?
2. Which management console does it report to? A tenant you do not own is the attack.
3. Check the approved agent: is it still running, still sending telemetry (DD-002), and did
   its own block list or exclusions change?
4. Uninstall the unapproved agent and rotate any credentials used on the host.

## To verify

- The `rogue_edr` fixture models the published pattern with a product from the catalog, not a
  lab capture.
- `// VERIFY-IN-LAB`: the KQL lists binaries inline; keep them in step with the catalog.
