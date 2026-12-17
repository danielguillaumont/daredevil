# Kingpin scorecard (SIMULATED)

> **SIMULATED — fixture replay, not lab evidence.** Each detection's offline proof scenario was replayed through its reference implementation. Nothing ran on a lab host; the lab scorecard is [scorecard.md](scorecard.md).

**15 of 15 detected in fixture replay**  
Time to detect: n/a (a fixture has no real clock)

| Detection | Technique | Result | Time to detect | Run |
|---|---|---|---|---|
| DD-001 Blinded host: EDR silent while other senses stay active | KP-SILENCE-WFP | ✅ detected | — | sim-blinded_wfp |
| DD-002 Per-source heartbeat gap | KP-KILL-SVC | ✅ detected | — | sim-svc_stop |
| DD-003 WFP filter targeting a security process | KP-SILENCE-WFP | ✅ detected | — | sim-blinded_wfp |
| DD-004 Fake AV registered in Security Center | KP-DECEIVE-WSC | ✅ detected | — | sim-wsc_fake |
| DD-005 Defender real-time protection disabled | KP-DECEIVE-RTP | ✅ detected | — | sim-rtp_off |
| DD-006 Tamper Protection blocked a change | KP-DECEIVE-TAMPER | ✅ detected | — | sim-tamper_blocked |
| DD-007 Vulnerable or known-killer driver loaded | KP-KILL-DRIVER | ✅ detected | — | sim-byovd |
| DD-008 Security service stopped or disabled | KP-KILL-SVC | ✅ detected | — | sim-svc_stop |
| DD-009 Event log cleared | KP-ERASE-LOG | ✅ detected | — | sim-log_clear |
| DD-010 Audit policy weakened | KP-ERASE-AUDIT | ✅ detected | — | sim-audit_weakened |
| DD-011 Sysmon tampering | KP-ERASE-SYSMON | ✅ detected | — | sim-sysmon_config |
| DD-012 Event channel or ETW provider went quiet | KP-ERASE-ETW | ✅ detected | — | sim-etw_quiet |
| DD-013 EDR cloud domains sinkholed | KP-SILENCE-DNS | ✅ detected | — | sim-dns_sinkhole |
| DD-014 Daredevil control tag set on a host | KP-DECEIVE-TAG | ✅ detected | — | sim-ignore_tag_self |
| DD-015 Daredevil content or collection tampered | KP-ERASE-CONTENT | ✅ detected | — | sim-content_tamper |

Regenerate with `uv run daredevil kingpin scorecard --simulated`.
