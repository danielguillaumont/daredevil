# DD-028 Phantom isolation

| | |
|---|---|
| Module | Echolocation (contradiction) |
| Family | deceive |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | Defender API `machineactions` (read-only, `Machine.Read.All`); `DnsEvents` (DNS server via AMA) |
| Needs | `mde_api.enabled: true` for the live source, or the `DaredevilIsolated` watchlist in Sentinel |
| Sigma | none: it joins a platform action with another sense over time |
| Kingpin | `KP-DECEIVE-ISOLATION`, a replay (offline proof: `phantom_isolation`) |

## What it detects

An `Isolate` machine action with status `Succeeded`, then, from
`contradictions.isolation_grace_minutes` (5) later until a succeeded `Unisolate`, at least
`contradictions.isolation_min_queries` (3) lookups through the corporate DNS server for names
that are not Defender cloud domains (`cloud_domains` in `security_products.yaml`).

| Signal | Confidence |
|---|---|
| 3 lookups after the grace period | 0.85 |
| each extra lookup | +0.01 (max 0.95) |

## Why it matters

Isolation is the button a SOC presses when it believes a host is compromised. From then on
the analyst stops worrying about that host: the portal says it is contained. An attacker who
holds SYSTEM on the host can remove or bypass the filters that enforce isolation, or keep a
channel the filters do not cover, and the portal will still say *Succeeded*: the action
reports what the sensor applied, not what the network sees. The DNS server is outside the
host, so it is a witness the attacker cannot reach. Lookups for anything but Defender's own
service after isolation mean the containment is fiction.

Machine actions are not in any advanced hunting or Log Analytics table, so Daredevil reads
them through the Defender API, read-only (`sources/mdeapi.py`), and never isolates or releases
anything itself (CLAUDE.md safety rule 5).

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| A real isolation | only Defender domains are resolved until the release | `real_isolation` |
| A normal week | no isolation | `baseline` |
| Selective isolation (Outlook, Teams allowed) | not modelled yet: see To verify | none |

## Triage

1. Confirm in the Action Center that the isolation is still in force and who requested it.
2. What did the host resolve, and which addresses did those names answer with? Block those at
   the perimeter now: the host's own containment is not working.
3. Contain from outside the host: disable its switch port or Wi-Fi access, revoke its
   certificates and the user's sessions. Then look for what removed the isolation filters
   (DD-003 WFP filter changes, DD-016 frozen sensor, DD-027 missed canaries).

## To verify

- `// VERIFY-IN-LAB`: that isolation really appears in no advanced hunting table, and the API
  host, token scope and field names of `machineactions` for the lab tenant.
- Which names an isolated device still resolves on its own (Defender and its dependencies:
  certificate revocation, time) so the allow-list does not alert on a real isolation.
- Selective isolation: whether the machine action records the isolation type, so Outlook and
  Teams lookups can be allowed for it.
- The `DaredevilIsolated` watchlist columns, and the playbook that fills it.
