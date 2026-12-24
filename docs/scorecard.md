# Kingpin scorecard

Built only from evidence that real Kingpin runs on the lab VMs wrote to [`docs/evidence/`](evidence/). A detection nobody has run in the lab is "not run", never assumed. The fixture replay is [scorecard-simulated.md](scorecard-simulated.md).

**5 of 31 detected · 5 of 31 run in lab**  
Median time to detect: 10.3 min  
Last run: 2026-12-22 02:05 UTC

| Detection | Technique | Result | Time to detect | Run |
|---|---|---|---|---|
| DD-001 Blinded host: EDR silent while other senses stay active | KP-SILENCE-WFP | ⏳ not run | — | — |
| DD-002 Per-source heartbeat gap | KP-KILL-SVC | ⏳ not run | — | — |
| DD-003 WFP filter targeting a security process | KP-SILENCE-WFP | ⏳ not run | — | — |
| DD-004 Fake AV registered in Security Center | KP-DECEIVE-WSC | ⏳ not run | — | — |
| DD-005 Defender real-time protection disabled | KP-DECEIVE-RTP | ⏳ not run | — | — |
| DD-006 Tamper Protection blocked a change | KP-DECEIVE-TAMPER | ✅ detected | 10.3 min | kp-20261222t015006z-d1c4aa on SRV22-LAB-01 |
| DD-007 Vulnerable or known-killer driver loaded | KP-KILL-DRIVER | ⏳ not run | — | — |
| DD-008 Security service stopped or disabled | KP-KILL-SVC | ⏳ not run | — | — |
| DD-009 Event log cleared | KP-ERASE-LOG | ✅ detected | 9.8 min | kp-20261222t012035z-32d708 on SRV22-LAB-01 |
| DD-010 Audit policy weakened | KP-ERASE-AUDIT | ✅ detected | 10.5 min | kp-20261222t013453z-d8d15e on SRV22-LAB-01 |
| DD-011 Sysmon tampering | KP-ERASE-SYSMON | ⏳ not run | — | — |
| DD-012 Event channel or ETW provider went quiet | KP-ERASE-ETW | ⏳ not run | — | — |
| DD-013 EDR cloud domains sinkholed | KP-SILENCE-DNS | ⏳ not run | — | — |
| DD-014 Daredevil control tag set on a host | KP-DECEIVE-TAG | ⏳ not run | — | — |
| DD-015 Daredevil content or collection tampered | KP-ERASE-CONTENT | ⏳ not run | — | — |
| DD-016 Security process frozen through WerFaultSecure (EDR-Freeze) | KP-KILL-FREEZE | ⏳ not run | — | — |
| DD-017 Bind link API loaded by a non-system process | KP-DECEIVE-BINDLINK | ⏳ not run | — | — |
| DD-018 Security agent left stopped by an interrupted installer | KP-KILL-INSTALLER | ⏳ not run | — | — |
| DD-019 Unapproved security agent appeared | KP-DECEIVE-ROGUEEDR | ⏳ not run | — | — |
| DD-020 Defender exclusion added | KP-DECEIVE-EXCLUSION | ✅ detected | 9.7 min | kp-20261222t020548z-64b183 on SRV22-LAB-01 |
| DD-021 Defender exclusions enumerated | KP-DECEIVE-RECON | ✅ detected | 54.0 min | kp-20261222t002119z-213f30 on SRV22-LAB-01 |
| DD-022 Defender boot-time removal list staged outside Defender | KP-KILL-BTR | ⏳ not run | — | — |
| DD-023 Safe mode boot configured | KP-KILL-SAFEBOOT | ⏳ not run | — | — |
| DD-024 Defender security intelligence updates frozen | KP-SILENCE-UPDATES | ⏳ not run | — | — |
| DD-025 Event logging switched off through the registry | KP-ERASE-CMDLINE | ⏳ not run | — | — |
| DD-026 Telemetry fading (slow poisoning) | KP-SILENCE-FADE | ⏳ not run | — | — |
| DD-027 Canary unseen by the EDR (selective blinding) | KP-DECEIVE-CANARY | ⏳ not run | — | — |
| DD-028 Phantom isolation | KP-DECEIVE-ISOLATION | ⏳ not run | — | — |
| DD-029 Healthy but unheard | KP-DECEIVE-UNHEARD | ⏳ not run | — | — |
| DD-030 Never-heard host | KP-SILENCE-NEVERHEARD | ⏳ not run | — | — |
| DD-031 Machine-speed blinding | KP-KILL-TEMPO | ⏳ not run | — | — |

Regenerate with `uv run daredevil kingpin scorecard`.
