# Kingpin scorecard

Built only from evidence that real Kingpin runs on the lab VMs wrote to [`docs/evidence/`](evidence/). A detection nobody has run in the lab is "not run", never assumed. The fixture replay is [scorecard-simulated.md](scorecard-simulated.md).

**0 of 15 detected · 0 of 15 run in lab**  
Median time to detect: —  
Last run: never

| Detection | Technique | Result | Time to detect | Run |
|---|---|---|---|---|
| DD-001 Blinded host: EDR silent while other senses stay active | KP-SILENCE-WFP | ⏳ not run | — | — |
| DD-002 Per-source heartbeat gap | KP-KILL-SVC | ⏳ not run | — | — |
| DD-003 WFP filter targeting a security process | KP-SILENCE-WFP | ⏳ not run | — | — |
| DD-004 Fake AV registered in Security Center | KP-DECEIVE-WSC | ⏳ not run | — | — |
| DD-005 Defender real-time protection disabled | KP-DECEIVE-RTP | ⏳ not run | — | — |
| DD-006 Tamper Protection blocked a change | KP-DECEIVE-TAMPER | ⏳ not run | — | — |
| DD-007 Vulnerable or known-killer driver loaded | KP-KILL-DRIVER | ⏳ not run | — | — |
| DD-008 Security service stopped or disabled | KP-KILL-SVC | ⏳ not run | — | — |
| DD-009 Event log cleared | KP-ERASE-LOG | ⏳ not run | — | — |
| DD-010 Audit policy weakened | KP-ERASE-AUDIT | ⏳ not run | — | — |
| DD-011 Sysmon tampering | KP-ERASE-SYSMON | ⏳ not run | — | — |
| DD-012 Event channel or ETW provider went quiet | KP-ERASE-ETW | ⏳ not run | — | — |
| DD-013 EDR cloud domains sinkholed | KP-SILENCE-DNS | ⏳ not run | — | — |
| DD-014 Daredevil control tag set on a host | KP-DECEIVE-TAG | ⏳ not run | — | — |
| DD-015 Daredevil content or collection tampered | KP-ERASE-CONTENT | ⏳ not run | — | — |

Regenerate with `uv run daredevil kingpin scorecard`.
