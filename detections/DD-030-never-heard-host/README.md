# DD-030 Never-heard host

| | |
|---|---|
| Module | Echolocation (coverage) |
| Family | silence |
| Severity | medium |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | expected-host inventory (`coverage.inventory`: CSV or Entra device export; `DaredevilInventory` watchlist in Sentinel); EDR history; DNS, identity, network or event log activity |
| Sigma | none: an absence across the whole history is not an event match |
| Kingpin | `KP-SILENCE-NEVERHEARD`, a count replay (offline proof: `never_heard`) |

## What it detects

A host in the inventory that the EDR sense has not reported once in the history Daredevil
reads (28 days plus the hunt), while another sense saw it in at least
`coverage.never_heard_min_windows` (2) windows of the hunt.

| Signal | Confidence |
|---|---|
| one other sense saw it | 0.80 |
| each extra sense | +0.05 (max 0.9) |

## Why it matters

Every other Daredevil detection compares a host with its own history. A host that never
reported has no history, so it never looks silent: it was never loud. The [v1
critique](../../docs/critique-v1.md) called this the biggest blind spot of all. It is also an
attack: remove or never install the sensor on the machine you plan to use, and wait out the
history window. Microsoft's device discovery finds unmanaged devices from the network side;
this rule closes the same gap from the inventory side, without needing discovery licensed.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| The inventory lists a retired server | no sense sees it: a stale row, listed by `daredevil coverage` | `inventory_stale` |
| No inventory configured | nothing is expected | `baseline` |
| Devices that can't run the sensor (printers, appliances) | leave them out of the inventory, or give them their own inventory file | none |

## Triage

1. Is the host really ours and in use? The evidence lists the inventory row (owner, group, OS)
   and which senses saw it.
2. Was it ever onboarded? Check the Defender device inventory and the onboarding package
   deployment. A device that was offboarded recently is an incident, not a backlog item:
   look for who ran the offboarding script.
3. Onboard it, or remove it from the inventory with a reason.

## To verify

- `// VERIFY-IN-LAB`: the `DaredevilInventory` watchlist columns, and that `SigninLogs`
  `DeviceDetail.displayName` and `IdentityLogonEvents.DeviceName` match the inventory's short
  names.
- DNS-only hosts: the Sentinel rule leaves DNS out (it names clients by IP); the Python engine
  maps IPs to hosts and includes it.
