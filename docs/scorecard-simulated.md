# Kingpin scorecard (SIMULATED)

> **SIMULATED — fixture replay, not lab evidence.** Each detection's offline proof scenario was replayed through its reference implementation. Nothing ran on a lab host; the lab scorecard is [scorecard.md](scorecard.md).

**31 of 31 detected in fixture replay**  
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
| DD-016 Security process frozen through WerFaultSecure (EDR-Freeze) | KP-KILL-FREEZE | ✅ detected | — | sim-edr_freeze |
| DD-017 Bind link API loaded by a non-system process | KP-DECEIVE-BINDLINK | ✅ detected | — | sim-bindlink_redirect |
| DD-018 Security agent left stopped by an interrupted installer | KP-KILL-INSTALLER | ✅ detected | — | sim-byoi |
| DD-019 Unapproved security agent appeared | KP-DECEIVE-ROGUEEDR | ✅ detected | — | sim-rogue_edr |
| DD-020 Defender exclusion added | KP-DECEIVE-EXCLUSION | ✅ detected | — | sim-exclusion_added |
| DD-021 Defender exclusions enumerated | KP-DECEIVE-RECON | ✅ detected | — | sim-exclusion_recon |
| DD-022 Defender boot-time removal list staged outside Defender | KP-KILL-BTR | ✅ detected | — | sim-btr_staged |
| DD-023 Safe mode boot configured | KP-KILL-SAFEBOOT | ✅ detected | — | sim-safe_mode_boot |
| DD-024 Defender security intelligence updates frozen | KP-SILENCE-UPDATES | ✅ detected | — | sim-updates_frozen |
| DD-025 Event logging switched off through the registry | KP-ERASE-CMDLINE | ✅ detected | — | sim-eventlog_registry_off |
| DD-026 Telemetry fading (slow poisoning) | KP-SILENCE-FADE | ✅ detected | — | sim-slow_fade |
| DD-027 Canary unseen by the EDR (selective blinding) | KP-DECEIVE-CANARY | ✅ detected | — | sim-canary_blind |
| DD-028 Phantom isolation | KP-DECEIVE-ISOLATION | ✅ detected | — | sim-phantom_isolation |
| DD-029 Healthy but unheard | KP-DECEIVE-UNHEARD | ✅ detected | — | sim-healthy_unheard |
| DD-030 Never-heard host | KP-SILENCE-NEVERHEARD | ✅ detected | — | sim-never_heard |
| DD-031 Machine-speed blinding | KP-KILL-TEMPO | ✅ detected | — | sim-machine_speed |

Regenerate with `uv run daredevil kingpin scorecard --simulated`.
