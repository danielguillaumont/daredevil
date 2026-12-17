# DD-015 Daredevil content or collection tampered

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | erase |
| Severity | high |
| ATT&CK | [T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/), [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | `SentinelAudit` (Sentinel auditing on), `AzureActivity` (Azure Activity connector) |
| Sigma | none: these are Azure control-plane logs, not endpoint events |
| Kingpin | `KP-ERASE-CONTENT`, a replay (offline proof: `content_tamper`) |

## What it detects

Changes to Daredevil's own pipeline, by anyone not in `tamper.approved_callers`:

| Change | Severity | Confidence |
|---|---|---|
| A Daredevil analytics rule deleted | high | 0.90 |
| A Daredevil analytics rule updated to `enabled: false` | high | 0.90 |
| A Daredevil data collection rule deleted | high | 0.90 |
| A Daredevil data collection rule rewritten | medium | 0.70 |
| A Daredevil watchlist deleted | high | 0.90 |
| A Daredevil watchlist rewritten | medium | 0.70 |

Findings use the changed resource as the host (`AZURE:<name>`), so each resource gets its own
case.

## Why it matters

The v1 threat model put rule and DCR tampering out of scope (E8, E9): "the problem is bigger
than EDR blinding". It is also the obvious next step for an intruder who has already blinded
a host and has, or steals, workspace rights. One disabled analytics rule and every later
blinding is silent. Nothing in v1 watched Daredevil itself.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| `daredevil deploy sentinel` re-deploys rules that stay enabled | routine updates are not alerts | `content_redeploy` |
| Someone disables a rule that isn't Daredevil's | not Daredevil content | `content_redeploy` |

Put the identity that runs `daredevil deploy` into `tamper.approved_callers` so its DCR and
watchlist writes don't alert.

## Triage

1. Who made the change (`Caller`, `ExtendedProperties.CallerName`) and from where
   (`CallerIpAddress`)? Is it a known admin or pipeline?
2. Re-enable or re-deploy (`daredevil deploy sentinel`) and run `daredevil verify` to check
   the content against the release manifest.
3. Hunt the gap: run `daredevil hunt --since` over the time the rule was off.

## To verify

- `// VERIFY-IN-LAB`: `SentinelAudit` `OperationName` wording for delete and update, and the
  layout of `ExtendedProperties.UpdatedResourceState`.
- Watchlist operations in `AzureActivity` (`MICROSOFT.SECURITYINSIGHTS/WATCHLISTS/WRITE`).
