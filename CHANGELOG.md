# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `security_products.yaml` catalog (security binaries, services, drivers, Security Center
  names, EDR cloud domains) with sourced entries, and matchers every rule shares.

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

[Unreleased]: https://github.com/danielguillaumont/daredevil/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/danielguillaumont/daredevil/releases/tag/v0.1.0
