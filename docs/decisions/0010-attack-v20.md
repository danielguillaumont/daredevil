# 0010: Map detections to current ATT&CK (v20.1), translate for Sentinel

- Status: accepted
- Date: 2026-12-01

## Context

BUILD_PLAN §6 mapped the detections to T1562 Impair Defenses and T1070.001. While wiring
pySigma validation, its ATT&CK tag check rejected every one of them. The Enterprise ATT&CK
bundle (version 20.1, modified 2026-11-05) has split the old Defense Evasion tactic into
**Stealth** (TA0005) and **Defense Impairment** (TA0112), and has revoked the IDs we used:

| Revoked | Replaced by |
|---|---|
| T1562 Impair Defenses, T1562.001 Disable or Modify Tools, T1562.006 Indicator Blocking | T1685 Disable or Modify Tools |
| T1562.002 Disable Windows Event Logging | T1685.001 Disable or Modify Windows Event Log |
| T1562.004 Disable or Modify System Firewall | T1686 (T1686.003 Windows Host Firewall) |
| T1070.001 Clear Windows Event Logs | T1685.005 Clear Windows Event Logs |

T1489 Service Stop and T1068 Exploitation for Privilege Escalation are unchanged.

Microsoft Sentinel's analytics-rule documentation still lists the ATT&CK v16 tactics (no
Defense Impairment), see
[Create analytics rules for Microsoft Sentinel solutions](https://learn.microsoft.com/en-us/azure/sentinel/isv/sentinel-analytic-rules-creation).

## Decision

1. Detections, Kingpin techniques, Sigma tags and docs use **current** ATT&CK IDs:

   | Detection | ATT&CK |
   |---|---|
   | DD-001, DD-002, DD-004, DD-005, DD-006, DD-011, DD-012, DD-013 | T1685 |
   | DD-003 | T1685, T1686.003 (the emulation adds Windows Firewall block rules) |
   | DD-007 | T1068 (BYOVD is described there), T1685 |
   | DD-008 | T1685, T1489 |
   | DD-009 | T1685.005 |
   | DD-010 | T1685.001 |

   Sigma rules also carry the tactic tag `attack.defense-impairment`.
2. `src/daredevil/data/attack.json` is a trimmed offline snapshot of the bundle (technique IDs,
   names, tactics, revoked-by map). `scripts/update_attack_snapshot.py` refreshes it.
   `daredevil detections validate` rejects unknown or revoked IDs (naming the replacement)
   and Sigma tags that differ from `detection.yaml`.
3. The Sentinel Bicep translates each ID to the newest pre-v18 parent it replaced (T1685 →
   T1562, T1685.005 → T1070) and maps Defense Impairment and Stealth to `DefenseEvasion`. This
   is marked VERIFY until Sentinel documents the newer tactics; then the translation goes.
4. pySigma's online ATT&CK tag validator is not used (it downloads the 55 MB bundle). The
   snapshot check replaces it so validation runs offline.

## Consequences

- IDs are correct for current ATT&CK, and a future revocation fails `detections validate`
  with the replacement named, rather than going stale silently.
- Sentinel incidents show the older T1562 / Defense Evasion mapping until Microsoft updates
  its schema; the README and rule descriptions carry the current IDs.
- Atomic Red Team folders are still named by the old IDs (T1562.001, T1070.001). Technique
  READMEs say so where they reference them.
