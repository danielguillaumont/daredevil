# KP-SILENCE-DNS: sinkhole the EDR cloud domains in the hosts file

| | |
|---|---|
| Emulates | DNS-based EDR silencing: the sensor runs but its cloud resolves to 0.0.0.0 |
| ATT&CK | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) Impair Defenses: Disable or Modify Tools |
| Proves | [DD-013](../../../detections/DD-013-edr-dns-tampering/README.md), then DD-002 and DD-001 |
| Method | Built-in file cmdlets: back up `hosts`, append `0.0.0.0 <domain>` lines, `ipconfig /flushdns` |
| Revert | Restore `hosts` from the backup (or strip the marked lines), flush, verify |
| Status | ⏳ LAB-PENDING: not yet run in the lab |

## What happens

1. `emulate.ps1` refuses to run if an old backup exists. Otherwise it copies `hosts` to
   `%ProgramData%\Daredevil\kingpin\KP-SILENCE-DNS.hosts` and appends one
   `0.0.0.0 <domain>  # daredevil-kingpin KP-SILENCE-DNS` line per domain.
2. It flushes the DNS cache and resolves each domain once, so the sinkhole answers show up at
   once.
3. Expected telemetry:
   - Sysmon **11** (hosts file written) and Sysmon **22** answers of `0.0.0.0` for the EDR
     domains → **DD-013**.
   - The host's EDR lookups disappear from the DC's `DnsEvents` while its other lookups
     continue → **DD-013** (second signal, after 120 minutes).
   - The EDR heartbeat stops → **DD-002** and **DD-001**.
4. `revert.ps1` restores the file, flushes the cache and fails if any marked line is left.

## Domains

The defaults are the EU gateway, event and cloud-protection names from
[`security_products.yaml`](../../../src/daredevil/data/security_products.yaml).
**VERIFY-IN-LAB:** before the run, list what the sensor really resolves
(`Get-DnsClientCache | Where-Object Entry -like '*microsoft.com'`) and pass those names with
`-Domain`.

## To verify

- The exact domain names the lab sensor uses (region- and onboarding-dependent).
- That Sysmon 22 logs answers served from the hosts file, and their `QueryResults` format.
