# DD-013 EDR cloud domains sinkholed

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | silence |
| Severity | high |
| ATT&CK | [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) |
| Data | `Event`: Sysmon 11 and 22, via AMA; `DnsEvents` (Windows DNS server); `DeviceFileEvents` (MDE) |
| Sigma | [`sigma.yml`](sigma.yml) (`dns_query`): the sinkhole signal only |
| Kingpin | `KP-SILENCE-DNS` (offline proof: `dns_sinkhole`) |

## What it detects

Two signals that the sensor's cloud domains ([MDE](https://learn.microsoft.com/en-us/defender-endpoint/configure-environment)
and Defender cloud protection, from `cloud_domains` in
[`security_products.yaml`](../../src/daredevil/data/security_products.yaml)) have been
pointed nowhere:

| Signal | Confidence |
|---|---|
| Sysmon 22 query for an EDR domain answered with 0.0.0.0 / 127.0.0.1 / :: / ::1 | 0.90 |
| hosts file written (Sysmon 11 or `DeviceFileEvents`), then the host's EDR lookups disappear from the DNS server log for 120 min, though it made ≥ 3 in the previous 24 h and its other DNS traffic continued | 0.80 |
| Both on the same host | 0.95 |

## Why it matters

This is the DNS version of WFP silencing (DD-003): a few lines in
`C:\Windows\System32\drivers\etc\hosts` and the sensor runs but never reaches its cloud.
It needs no tool, no driver and no WFP API, and it leaves no 5447. The corporate DNS
server sees the lookups stop, because the host now answers them locally; that absence is the
signal.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| EDR lookups resolving normally | real addresses | `baseline` |
| Admin adds an intranet entry to `hosts` | EDR lookups keep reaching the DNS server | `hosts_admin_entry` |

A laptop leaving the corporate network right after a hosts edit stays quiet too: its DNS
sense goes silent with it.

## Triage

1. Read the hosts file on the host (Live Response `getfile`, or remotely) and look for EDR
   domains.
2. Which process wrote it? Sysmon 11 `Image`, or `DeviceFileEvents` initiating process.
3. Remove the entries and flush the cache (`ipconfig /flushdns`), then check that DD-002's
   EDR heartbeat recovers.
4. If the hosts file is clean, look at NRPT / DNS client policy and the configured resolver.

## Not covered

Name Resolution Policy Table (NRPT) rules and rogue resolvers do not write the hosts file.
The sinkhole signal still catches them if Sysmon 22 is collected.

## To verify

- `// VERIFY-IN-LAB`: Sysmon 22 `QueryName` / `QueryResults` layout and the `::ffff:` answer
  format for hosts-file answers.
- That `DeviceFileEvents` records hosts-file modifications.
- Mapping `DnsEvents.ClientIP` to a host (`DeviceNetworkInfo` join here; the Phase 3 hostmap
  replaces it).
