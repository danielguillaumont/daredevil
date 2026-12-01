# KP-ERASE-AUDIT: remove success auditing for Logon

| | |
|---|---|
| Emulates | Quietly weakening the audit policy instead of clearing the log |
| ATT&CK | [T1562.002](https://attack.mitre.org/techniques/T1562/002/) Impair Defenses: Disable Windows Event Logging |
| Proves | [DD-010](../../../detections/DD-010-audit-policy-weakened/README.md) |
| Method | Built-in `auditpol /set /subcategory:{0CCE9215-…} /success:disable` (Logon) |
| Revert | `auditpol /restore` from the backup taken first, then a check of the subcategory |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## What happens

1. `emulate.ps1` refuses to run if an old backup exists, because it would overwrite the good
   policy with a weakened one. Otherwise it backs up the full policy to
   `%ProgramData%\Daredevil\kingpin\KP-ERASE-AUDIT.csv`.
2. It removes success auditing from **Logon** (by GUID, independent of display language).
3. Expected telemetry: Security **4719** with `AuditPolicyChanges` = Success removed
   (`%%8448`) → **DD-010**.
4. `revert.ps1` runs `auditpol /restore`, compares the subcategory's inclusion setting with the
   backup and deletes the backup only when they match.

## To verify

- auditpol's CSV column names (`Subcategory GUID`, `Inclusion Setting`) on the lab build.
- That `auditpol /restore` itself logs 4719 "Success added" (expected and harmless: DD-010
  ignores additions).
