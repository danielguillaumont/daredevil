# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-01

Phase 3, "See without eyes". Offline gate passed; lab runs are pending (lab evidence: 0 of 13).

### Added
- Host identity resolution (ADR 0011): DeviceId, Entra ID, FQDN and short-name keys plus
  time-bound IP claims, with a mapping confidence on every attributed reading. Shared, stale and
  static IPs are down-weighted (`hostmap:` in the config).
- Echolocation engine and DD-001 Blinded host: EDR silent (heartbeat gap or unhealthy sensor)
  while at least two independent senses still see the host for two or more windows; critical
  when a Tripwire or Scent finding precedes it. New scenarios: `vpn_ip_reuse` and the generated
  48 h `normal_48h` (sleep, VPN drop, patch reboots), which stays quiet.
- Scent and DD-007 Vulnerable driver: `daredevil scent update` builds a trimmed LOLDrivers
  snapshot (hashes and names only, Apache-2.0, attributed) tagged with Microsoft's driver
  blocklist; `daredevil scent watchlist` exports the Sentinel watchlist. New false-positive
  scenario `vendor_driver_update`.
- KP-KILL-DRIVER: source of a benign, do-nothing KMDF test driver with build and test-signing
  instructions (never compiled or signed in the repo); `emulate.ps1` loads only a driver signed
  by the lab test certificate and listed in the local test blocklist. The fixture hash is fake.
- DD-012 Event channel or ETW provider went quiet (per-channel heartbeat with other channels
  still logging) and KP-ERASE-ETW (`wevtutil sl /e:false`, reverted with `/e:true`).
- `daredevil kingpin run|all`: guard, Hyper-V checkpoint, `emulate.ps1` over PowerShell
  remoting, read-only Sentinel alert polling, `revert.ps1` and checkpoint restore (which always
  run), evidence in `docs/evidence/`.
- `daredevil kingpin scorecard [--simulated] [--check]`: lab scorecard and badge from lab
  evidence only, plus a separate, clearly labelled SIMULATED fixture-replay scorecard; CI checks
  both are current.

### Fixed
- Mis-encoded section signs in `config.py` docstrings.

### Lab and live status
- Lab evidence: 0 of 13 detections run in the lab. Simulated fixture replay: 13 of 13
  (SIMULATED, not lab evidence).
- LAB-PENDING: `kingpin all` on WIN11-LAB-02, the KP-DECEIVE-WSC replay ingest and the ddtest.sys
  build for KP-KILL-DRIVER; 48 h of real lab activity without DD-001; `// VERIFY-IN-LAB` markers
  in DD-001, DD-007, DD-012 and `kingpin/lab.py`.
- LIVE-PENDING: upload the `DaredevilDriverIntel` watchlist; confirm Defender `externaldata`
  reaches the LOLDrivers CSV.

## [0.2.0] - 2026-12-01

Phase 2, "Tripwires". Offline gate passed; lab runs are pending (lab evidence: 0 of 13).

### Added
- `security_products.yaml` catalog (security binaries, services, drivers, display names,
  Security Center names, EDR cloud domains) with sourced entries, and matchers every rule shares.
- Tripwire detections DD-003 (WFP filter targeting a security process), DD-004 (fake AV
  registered in Security Center), DD-006 (Tamper Protection blocked a change), DD-008 (security
  service stopped or disabled), DD-010 (audit policy weakened), DD-011 (Sysmon config change or
  unload) and DD-013 (hosts/DNS tampering for EDR cloud domains), each with Sentinel KQL, Sigma,
  a Python reference, true-positive and false-positive scenarios, and a README.
- Kingpin techniques KP-SILENCE-WFP, KP-DECEIVE-TAMPER, KP-DECEIVE-WSC (replay), KP-KILL-SVC,
  KP-ERASE-AUDIT, KP-ERASE-SYSMON and KP-SILENCE-DNS, using built-in tooling only, with
  verifying `revert.ps1` scripts, PSScriptAnalyzer and fully mocked Pester tests.
- Case correlation: findings per host within two hours become one case with a timeline
  (`hunt` table and `--json`).
- `daredevil export sigma [OUTDIR] [--check]`: pySigma parsing and validators in CI and
  pre-commit.
- Offline ATT&CK snapshot (`src/daredevil/data/attack.json`) and
  `scripts/update_attack_snapshot.py`; `detections validate` rejects revoked or unknown IDs and
  Sigma tags that differ from `detection.yaml`.

### Changed
- Detections map to ATT&CK v20.1: T1562.x and T1070.001 were revoked, so rules now use T1685,
  T1685.001, T1685.005 and T1686.003. The Sentinel Bicep translates them to the v16 IDs it
  documents (ADR 0010).

## [0.1.0] - 2026-12-01

Phase 1, "Hear the silence". Offline gate passed; lab and live checks are pending.

### Added
- Repository scaffold: Python 3.12 package, uv, ruff, mypy (strict), pytest, pre-commit.
- Core models, layered configuration, telemetry source protocol and offline fixture source.
- Detection registry with JSON Schema validation and a scenario test harness.
- Synthetic telemetry generator: 3 lab hosts x 7 days plus attack and false-positive scenarios.
- Heartbeat engine and DD-002 per-source heartbeat gap.
- Tripwire helpers, DD-005 Defender real-time protection disabled and DD-009 event log cleared
  (Sentinel KQL, Defender XDR KQL, Sigma).
- Live `LogAnalyticsSource` (read-only queries, zero-filled readings, EventData parsing) and
  `daredevil doctor` (config, detections, fixtures, workspace mode, DCRs, lab reachability).
- Bicep deployment: Windows events DCR (AMA), analytics rules generated from the catalog,
  Radar v0 workbook, and `daredevil deploy sentinel [--what-if]`.
- Lab build guide (`lab/README.md`), Hyper-V lab and checkpoint scripts, lab marker, Sysmon
  and audit-policy onboarding, with PSScriptAnalyzer and fully mocked Pester tests.
- Kingpin safety guard (allow-list + lab marker + revert required, no bypass, audited),
  `daredevil kingpin list|check`, and emulations KP-DECEIVE-RTP and KP-ERASE-LOG.

### Lab and live status
- Lab evidence: 0 of 13 detections run in the lab. All offline results are fixture replays,
  labelled SIMULATED.
- LAB-PENDING: Kingpin runs of KP-DECEIVE-RTP (DD-005) and KP-ERASE-LOG (DD-009);
  `// VERIFY-IN-LAB` markers in DD-002, DD-005 and DD-009.
- LIVE-PENDING: Azure what-if/deploy against a real workspace; live parity tests.

[Unreleased]: https://github.com/danielguillaumont/daredevil/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/danielguillaumont/daredevil/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/danielguillaumont/daredevil/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/danielguillaumont/daredevil/releases/tag/v0.1.0
