# Deploying Daredevil to Microsoft Sentinel

Everything here is Bicep. No tenant, subscription or workspace identifiers are stored in the
repository: pass them on the command line.

| File | What it deploys |
|---|---|
| [`main.bicep`](main.bicep) | Entry point. Optionally creates the workspace and enables Sentinel (lab use). |
| [`modules/dcr-windows-events.bicep`](modules/dcr-windows-events.bicep) | Data collection rule for the Azure Monitor Agent: Security → `SecurityEvent`; System, Application, Defender Operational, PowerShell Operational and Sysmon → `Event`. Associates Azure Arc machines. |
| [`rules/analytics-rules.bicep`](rules/analytics-rules.bicep) | **Generated** Sentinel analytics rules, one per detection (`sentinel.kql` + `detection.yaml`). |
| [`workbook/radar.json`](workbook/radar.json) | Radar v0 workbook: per-host sense status grid and recent Daredevil alerts. |

## Commands

```bash
# Offline: regenerate rules from the catalog and compile the template (no Azure needed)
uv run daredevil deploy sentinel --what-if

# Azure what-if against a real resource group (needs `az login`)
uv run daredevil deploy sentinel --what-if -g <resource-group> -w <workspace-name>

# Deploy. Rules are created disabled until --enable-rules.
uv run daredevil deploy sentinel -g <resource-group> -w <workspace-name>
```

Equivalent raw CLI:

```bash
az deployment group what-if -g <rg> -f deploy/main.bicep -p workspaceName=<ws>
az deployment group create  -g <rg> -f deploy/main.bicep -p workspaceName=<ws> machineResourceIds='["/subscriptions/.../providers/Microsoft.HybridCompute/machines/WIN11-LAB-01"]'
```

## Notes

- **Rules start disabled.** Heartbeat rules need 48 h of history and a 7-day baseline before
  they are meaningful. Enable them once the lab has been collecting for a couple of days.
- **Defender XDR data.** `Device*` tables arrive through the Microsoft Defender XDR data
  connector, which is enabled in the portal, not by this template.
- **Network, DNS and identity senses** use ASIM parsers (`_Im_NetworkSession`, `_Im_Dns`) and
  `SigninLogs`/`IdentityLogonEvents`. Their connectors depend on your firewall, DNS server
  and Entra ID setup; see [`lab/README.md`](../lab/README.md).
- **Ingestion cost.** The DCR collects whole channels because Heartbeat needs volumes. In the
  two-VM lab that is a few hundred MB per day.
- `NRT` rules are supported by the generator, but the shipped detections use `Scheduled`
  because the Bicep type definitions don't list `NRT` yet.

## Status

`az bicep build` passes in CI. A real `what-if`/`create` against a Sentinel workspace is
**LIVE-PENDING** until a lab workspace exists.

## Least privilege for Daredevil itself

Whoever holds Daredevil's identity can read what Daredevil reads. In v1 that was "the
workspace". [`roles/daredevil-reader.json`](roles/daredevil-reader.json) is a custom Azure
role that can query only the tables Daredevil's detections and Verdict read (table-level
RBAC, `Microsoft.OperationalInsights/workspaces/query/<Table>/read`), plus reading
watchlists. A unit test keeps it in step with the tables the code queries.

```bash
# Put your resource group into AssignableScopes first.
az role definition create --role-definition deploy/roles/daredevil-reader.json
az role assignment create --assignee <daredevil-identity> --role "Daredevil Reader" \
  --scope /subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<ws>
```

- ASIM parsers (`_Im_NetworkSession`, `_Im_Dns`) read the tables behind them. Add those
  tables (for example your firewall's `CommonSecurityLog` source) to the role.
- Give the identity that **deploys** Daredevil (`daredevil deploy sentinel`) a separate,
  time-bound role, and list it in `tamper.approved_callers` so its changes don't raise DD-015.
- Every KQL statement Daredevil sends is logged, hash-chained, to `audit/queries.jsonl`
  (`daredevil audit verify`). `// VERIFY-IN-LAB`: table-level read actions for `Device*`
  tables that arrive through the Defender XDR connector.
