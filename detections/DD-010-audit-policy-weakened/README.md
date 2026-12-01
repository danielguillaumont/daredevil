# DD-010 Audit policy weakened

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | erase |
| Severity | high |
| ATT&CK | [T1562.002 Impair Defenses: Disable Windows Event Logging](https://attack.mitre.org/techniques/T1562/002/) |
| Data | `SecurityEvent` 4719, via AMA |
| Sigma | [`sigma.yml`](sigma.yml) (`security`) |
| Kingpin | `KP-ERASE-AUDIT` (offline proof: `audit_weakened`) |

## What it detects

[4719 "System audit policy was changed"](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719)
where `AuditPolicyChanges` contains **Success removed** (`%%8448`) or **Failure removed**
(`%%8450`). Confidence 0.85, +0.05 for each extra subcategory weakened in the same burst
(maximum 0.95).

## Why it matters

Clearing the log (DD-009) is loud. Turning auditing off is quieter: the Security log keeps
flowing, but from now on it no longer records logons, process creation or the next policy
change. `auditpol /set /subcategory:"Logon" /success:disable` takes one line and needs no
special tooling. Heartbeat (DD-002) sees only a drop in volume, which may be too small to cross
its threshold, so the change itself must be caught.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Group Policy re-applying the same audit policy | logs no removal | `baseline` |
| Turning off Filtering Platform Connection / Packet Drop (very noisy) | in `tripwire.audit_tuning_subcategories` | `audit_tuning` |

Add other subcategories your organisation deliberately keeps off to the tuning list.

## Triage

1. Who made the change (`SubjectUserName`, `SubjectLogonId`)? A machine account (`HOST$`)
   usually means Group Policy: compare with the GPO's audit settings.
2. Which subcategories? Losing Logon, Process Creation, Audit Policy Change or Security System
   Extension is serious.
3. Put the policy back (`auditpol /restore` from a known-good backup, or `gpupdate /force`),
   then review what happened on the host while it was off.

## To verify

- `// VERIFY-IN-LAB`: whether `SubcategoryGuid` and `AuditPolicyChanges` are populated columns
  in `SecurityEvent` for 4719, and whether the changes arrive as `%%8448` codes or rendered
  text. The KQL accepts both.
- The Filtering Platform subcategory GUIDs in the tuning list.
