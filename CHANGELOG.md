# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- A new project site landing page: a plain-words pitch, an interactive sense monitor that
  shows a blinded host next to a sleeping one (CSS only, no JavaScript), the four attack
  families with their detections, a "get started" panel (offline, Docker, Sentinel), and a
  filterable detection catalog. Display type is Bricolage Grotesque (SIL OFL), self-hosted.
- `docs/cli.md`: every command in one place.

- First lab evidence: DD-006, DD-009, DD-010, DD-020 and DD-021 detected in Sentinel on the Azure
  lab VM (5 of 31).
- Azure lab (`lab/azure/`, ADR 0023): one Windows Server 2022 VM, Defender for Endpoint
  through Defender for Servers, a Sentinel workspace, built and deleted by script, for about
  $1.45 a day. Kingpin takes OS-disk snapshots there (`kingpin.platform: azure`), reaches hosts
  by address (`kingpin.addresses`) and can accept self-signed WinRM certificates
  (`kingpin.skip_cert_check`); the marker probe then also checks the remote computer name. The
  data collection rule can be associated with Azure VMs (`vmResourceIds`), and `SRV22-LAB-0x`
  joins the lab naming pattern.

### Changed

- README rewritten to be skimmable: the asleep-or-blinded picture first, a short quickstart, and a
  validation section that separates lab-verified, recorded and simulated results. The long command
  list moved to `docs/cli.md` and the full detection table lives in the catalog.
- Screenshots and the demo GIF retaken, showing the current lab count. The
  project site, demo script, threat model and evidence notes state 5 of 31 as well.
- DD-001, DD-002 and DD-012 run hourly instead of every 15 minutes. Sentinel refuses a scheduled
  rule that looks back 2 days or more (these look back 8) and runs more often than hourly, so
  their rules failed to deploy. The 15-minute windows are unchanged; a lasting silence is now
  raised up to an hour later. Loading a detection now checks this limit.
- Azure lab defaults: `northcentralus` and `Standard_B2als_v2`, the region and B size an Azure
  for Students subscription is allowed and offered (`eastus` and `Standard_B2s` are not).

### Fixed

- Sentinel deployment: techniques Sentinel's ATT&CK v16 schema already knows (T1543.003,
  T1518.001) were translated to the deprecated IDs they once replaced (T1050, T1063), which
  Sentinel rejects; only techniques newer than v16 are translated now. `deploy/main.bicep` no
  longer declares the workspace twice (Bicep 0.49 emitted the `existing` reference as a second
  resource), and the data collection rule deploys after Sentinel. The Sentinel
  solution, which owns the `SecurityEvent` table, is now declared: rebuilding a lab within 14
  days of deleting it recovers the old workspace without that solution. The Azure lab script also
  retries while a new workspace's tables are still being created.
- Four analytics rules that Sentinel refused to enable: DD-001 mixed whole and decimal numbers in
  its baseline, DD-030 used an expression in `distinct`, and DD-007, DD-028 and DD-030 failed while
  their watchlist wasn't uploaded yet (they now match nothing until it is). All 31 queries run
  against a real Sentinel workspace.
- `daredevil doctor` checks lab hosts at their `kingpin.addresses` address, so an Azure lab VM
  is no longer reported as unreachable because its name isn't in DNS.
- Azure lab script: the Sentinel deployment's VM ID list goes through a parameters file
  (Windows argument quoting broke the inline JSON). Lab native commands fail on their exit code
  only, so Sysmon's stderr banner no longer stops onboarding under Windows PowerShell 5.1, and
  a re-run keeps the first audit policy backup instead of failing on it.
- ECS mapping: Sophos Central events carry `event.module: sophos_central`, not `sophos`
  (that is the Sophos firewall integration), so Sophos endpoint events were not read as the
  EDR sense. The Elastic `event.module` values and the Falcon FDR Splunk sourcetype are now
  checked against the vendors' packages, and Falcon's `*.cloudsink.net` hosts against a
  published network-requirements list; the SentinelOne and Sophos sourcetypes, the Falcon
  service name and the Sophos cloud domains stay VERIFY-IN-LAB.
- Release workflow: the CycloneDX SBOMs are no longer written with `--output-reproducible`,
  which drops `serialNumber` and made `actions/attest` reject them, and the wheel's SBOM
  attestation names the one SBOM file instead of a glob. v10.0.0's release failed on both.
  CI now checks the fields the attestation needs.

## [10.0.0] - 2026-12-17

"Platform": Daredevil for any EDR and any SIEM export, shipped with an SBOM and provenance
([ADR 0022](docs/decisions/0022-platform.md), [docs/platform.md](docs/platform.md)).

### Added
- EDR vendor profiles (`edr.profile`, `daredevil profiles`, `hunt --profile`): mde,
  crowdstrike, sentinelone, sophos, elastic. Detections carry `edr_scope` (`any` or
  `defender`); Defender-only rules are skipped and listed as not applicable.
- CrowdStrike Falcon and Sophos in the security product catalog (sourced or VERIFY-IN-LAB).
- Generic NDJSON source: `--offline` reads a folder of SIEM exports through a mapping (`ecs`,
  `splunk` or your own) plus summary rows for history. `daredevil export ndjson` writes any
  fixture in that shape.
- Gate export `tests/fixtures/ndjson/falcon_blinded`: a Falcon estate exported from Elastic.
- Dockerfile and a CI job that builds and smoke-tests the image.
- Release: wheel, sdist and a CycloneDX SBOM attached; build provenance attested for every
  asset and for the GHCR image (`gh attestation verify`).
- Build report for v2 to v10 (`docs/BUILD_REPORT.md`); threat model T14.

## [9.0.0] - 2026-12-17

"Agentic SOC": agents can ask Daredevil, and Verdict holds up when the telemetry talks back
([ADR 0021](docs/decisions/0021-agentic-soc.md), [docs/mcp.md](docs/mcp.md)).

### Added
- `daredevil mcp`: a read-only MCP server over stdio (hosts, findings, cases, case files,
  coverage, detections). Results are labelled untrusted and clipped; every call is audited
  to `audit.mcp_log`.
- `daredevil eval`: Verdict golden cases and a prompt-injection corpus, scored against a
  scripted model, an obedient one (does what the injected text says) or Claude. Runs in CI.
- Injection tripwire (`verdict/injection.py`): text in telemetry that addresses a model adds
  an `[Injection suspected]` headline and warning, and keeps confidence at least at the
  detections'.
- DD-031 Machine-speed blinding: three or more different blinding moves on one host within
  `correlation.machine_speed_seconds`. Replay KP-KILL-TEMPO.
- Fixtures: `machine_speed`, `human_speed`, `admin_pair`, `injection_bait`, `injection_filter`.
- Threat model T13 (telemetry written for the model).

### Changed
- Logs go to stderr, so `--json` output and the MCP channel stay clean.
- Containment advice treats DD-028 and DD-031 cases as an EDR that can't be relied on.

## [8.0.0] - 2026-12-17

"Coverage map": what should be seen, and is it
([ADR 0020](docs/decisions/0020-coverage-map.md), [docs/coverage.md](docs/coverage.md)).

### Added
- `daredevil coverage`: per-host sense coverage against an expected-host inventory (CSV or
  Entra device export), graded never seen, no EDR, partial or covered; rule health; a plain
  list of blind spots. `--json`, `--markdown`, `--strict`.
- DD-030 Never-heard host: an inventory host other senses see that the EDR never reported.
  Count replay KP-SILENCE-NEVERHEARD.
- Rule health: the tables each rule's KQL reads, graded dead, degraded or ok by freshness
  (`coverage.stale_hours`), from one read-only query on the live source.
- `daredevil export layer`: an ATT&CK Navigator layer (`docs/attack-layer.json`) scoring each
  technique by its best evidence tier; checked in CI.
- Fixtures: `never_heard`, `inventory_stale`, `coverage_gaps`; fixture inventories
  (`inventory.csv`).
- Threat model T12 (the coverage report is a map of blind spots).


## [7.0.0] - 2026-12-17

"Canaries and contradictions": catch an EDR that lies, not only one that is silent
([ADR 0019](docs/decisions/0019-canaries-and-contradictions.md)).

### Added
- DD-027 Canary unseen by the EDR: the canary's marked process start seen by Sysmon or 4688 but
  not by Defender for Endpoint, two beats in a row. Replay KP-DECEIVE-CANARY.
- `deploy/canary`: install, run and uninstall scripts for the canary scheduled task (`-WhatIf`,
  Pester tests, linted with the lab scripts).
- DD-028 Phantom isolation: Defender reports the device isolated, the DNS server still hears it
  resolve other names. Replay KP-DECEIVE-ISOLATION.
- DD-029 Healthy but unheard: an EDR heartbeat gap while the sensor reports itself healthy.
  Count replay KP-DECEIVE-UNHEARD.
- `mde_api`: read-only Defender API source for isolation machine actions (`Machine.Read.All`,
  HTTPS only, off by default); `contradictions` settings.
- Fixtures: `canary_ok`, `canary_blind`, `canary_off`, `phantom_isolation`, `real_isolation`,
  `healthy_unheard`.
- Threat model T10 (the Defender API identity) and T11 (an attacker who learns the canary).


## [6.0.0] - 2026-12-17

"Stronger baselines": slow poisoning, new hosts and late data no longer get past Heartbeat
([ADR 0018](docs/decisions/0018-stronger-baselines.md)).

### Added
- DD-026 Telemetry fading: last week's median day under half of the three weeks before on
  EDR, event log or Sysmon, while another sense held. Count replay KP-SILENCE-FADE.
- A 28-day reference floor for every heartbeat baseline (`heartbeat.long_horizon_days`).
- Peer baselines inside host groups for hosts with no history (`heartbeat.peer_baseline`).
- `heartbeat.ingestion_lag_minutes` (15): the newest windows are not judged yet.
- `daredevil lag`: per-table ingestion delay from the workspace, checked against the setting.
- Fixtures: `long_quiet` (five weeks), `slow_fade`, `quiet_fortnight`, `late_ingest`.

### Changed
- Live per-window counts resolve hosts by device ID (MDE, Entra) before name.
- `live.timespan_hours` defaults to 720 (30 days) to cover the reference period.

## [5.0.0] - 2026-12-17

"Always on": Daredevil runs as a service and alerts once per incident
([ADR 0017](docs/decisions/0017-always-on.md), [docs/watch.md](docs/watch.md)).

### Added
- `daredevil watch run [--once]`, `watch replay`, `watch status`, `watch test`.
- Incidents per host episode in a SQLite state store; alerts only when one opens, escalates
  (a more severe finding, or duration past `watch.escalate_after_minutes`) or resolves.
- Outputs: JSON lines, webhooks (generic, Slack, Teams Adaptive Card) with URLs from the
  environment only, syslog RFC 5424 with a CEF or JSON body. An outbox retries failed sends in
  order; dropped alerts make `--once` exit 3.
- Watch's own heartbeat alert (threat model T9: alert on its absence).
- `host_groups`: per-group overrides of detection thresholds, applied by `hunt` and `watch`.
- `watch_week` fixture and the Phase 8 gate test.

## [4.0.0] - 2026-12-17

"Real-world proof": every detection hunted over public recordings made by someone else
([ADR 0016](docs/decisions/0016-recorded-evidence.md)).

### Added
- `daredevil import otrf|evtx PATH` hunts a recording, or writes it as an offline fixture with
  `--out`. EVTX support is the optional `evtx` extra (`uv sync --extra evtx`).
- `recorded/catalog.yaml`: 11 public recordings (OTRF Security-Datasets, EVTX-ATTACK-SAMPLES)
  pinned by commit URL and SHA-256, with the detections each should fire.
- `daredevil recorded list|fetch|run|check` and a third evidence tier, RECORDED, with its own
  scorecard (`docs/scorecard-recorded.md`) and badge: 5 detections fire on recordings.
- DD-025 Event logging switched off through the registry (MiniNt key, EventLog `Start`=4 by
  anything but services.exe, a log's file redirected, command lines removed from 4688).
  Found by the recordings; script KP-ERASE-CMDLINE.
- CI: offline `recorded check`, and a job that downloads the recordings and reproduces the
  scorecard.

## [3.0.0] - 2026-12-17

"New blindings": the 2025–26 techniques that blind an EDR without a vulnerable driver
([ADR 0015](docs/decisions/0015-new-blindings.md)).

### Added
- DD-016 Security process frozen through WerFaultSecure (EDR-Freeze). Replay KP-KILL-FREEZE.
- DD-017 Bind link API loaded by a non-system process (EDR-Redir). Replay KP-DECEIVE-BINDLINK.
- DD-018 Security agent left stopped by an interrupted installer (bring your own installer).
  Replay KP-KILL-INSTALLER.
- DD-019 Unapproved security agent appeared (bring your own EDR). Replay KP-DECEIVE-ROGUEEDR.
- DD-020 Defender exclusion added, graded high for broad paths and executable extensions.
  Script KP-DECEIVE-EXCLUSION (an empty folder under `C:\DaredevilLab`, reverted).
- DD-021 Defender exclusions enumerated. Script KP-DECEIVE-RECON (read-only `reg query`).
- DD-022 Defender boot-time removal list staged outside Defender (`BTR.sys` abuse). Replay
  KP-KILL-BTR.
- DD-023 Safe mode boot configured. Script KP-KILL-SAFEBOOT (`bcdedit`, no reboot, reverted).
- DD-024 Defender security intelligence updates frozen. Replay KP-SILENCE-UPDATES.
- `senses/process.py`: one process-start and image-load shape across `DeviceProcessEvents`,
  Sysmon 1/7 and Security 4688; `DeviceImageLoadEvents` in live queries.
- `blinding:` config section (WER parents, bind link DLLs and allowed folders, installers and
  timings, approved products, approved exclusions, update failure threshold).
- 18 scenarios (a true positive and a false positive per detection) and Pester tests for the
  three script emulations.

### Changed
- The Kingpin runner test derives the replay set from the `replay.jsonl` files instead of a
  fixed list.

## [2.0.0] - 2026-12-17

"Watch the watcher": what happens if someone turns Daredevil against its owner
([ADR 0014](docs/decisions/0014-watch-the-watcher.md), [roadmap](ROADMAP.md),
[review of v1](docs/critique-v1.md)).

### Added
- DD-014 Daredevil control tag set on a host: a device writes `daredevil-ignore` (or the lab
  marker) into its own Defender device tag, or the tag appears in the inventory. Kingpin
  KP-DECEIVE-TAG (reversible registry write) and scenarios `ignore_tag_self`,
  `device_tag_routine`.
- DD-015 Daredevil content or collection tampered: a Daredevil analytics rule deleted or
  disabled, its data collection rule deleted or rewritten, its watchlist changed
  (`SentinelAudit`, `AzureActivity`). Kingpin KP-ERASE-CONTENT (replay) and scenarios
  `content_tamper`, `content_redeploy`. Live sources read both tables as the pseudo-host
  `AZURE`.
- `suppressions:` in config: one host, an owner, a reason and an expiry (optionally limited to
  some detections). Expired suppressions stop working and are printed on every hunt and in
  `hunt --json`.
- Hash-chained audit logs (`daredevil.audit`): the Kingpin audit log, and a new query log
  (`audit/queries.jsonl`) of every KQL statement Daredevil sends, with operator and time
  range. `daredevil audit verify` names the first removed or edited line.
- `daredevil verify` and `detections/MANIFEST.sha256`: a SHA-256 manifest of every detection
  file and the products catalog, checked in CI.
- Radar API token (`DAREDEVIL_API_TOKEN`): required off loopback; `serve` refuses to start
  without one. Bearer header, or an HttpOnly cookie set by `/auth?t=` for a browser.
- `deploy/roles/daredevil-reader.json`: a least-privilege custom role with table-level read,
  kept in step with the tables the code queries by a unit test.
- `kingpin.yaml` `expect.entity` for alerts whose entity is not a host.
- Docs: [hostile review of v1](docs/critique-v1.md), [roadmap to v10](ROADMAP.md), threat
  model section "Daredevil turned against us".

### Changed
- **Breaking:** a `daredevil-ignore` device tag no longer suppresses findings. Move such hosts
  to `suppressions:` with an expiry.
- **Breaking:** the Kingpin guard needs the registry marker by default
  (`kingpin.require_registry_marker: true`); a device tag alone is refused.
- Verdict's `run_kql` must be bound to the case host: `<Table> | where <host column> ==
  "<host>"`, one table, no `union`, `join`, `let`, cross-workspace calls or `or` in the host
  filter (`verdict/kqlscope.py`, fails closed).

### Fixed
- The Sigma check no longer downloads MITRE D3FEND data (pySigma's `d3_fendtag` validator),
  so it runs offline and in sandboxes; `detections validate` refuses `d3fend.` tags instead.

### Added
- Brand: an original sonar identity (rings, a sweep, one ring gone dark), with logo, wordmarks,
  favicon set and social preview, generated by `scripts/build_brand.py`. `web/src/tokens.css` is
  the single source for colour and type, and the Radar app uses it. See `docs/brand/BRAND.md`.
- Project site on GitHub Pages: a landing page whose catalog and status are generated from the
  repo at build time, and the Radar demo running in the browser on exported fixture data
  ("Demo — synthetic fixture data"). `daredevil export site` writes the data. ADR 0013.
- CI: a site job (build, Playwright smoke test, Lighthouse gate on the landing page), a CodeQL
  workflow, Dependabot (uv, npm, GitHub Actions) and `release.yml`, which builds and attaches
  the Sentinel package and scorecards on every `v*` tag (`scripts/release_assets.py`).
- SECURITY.md (private reporting and the safety posture), CONTRIBUTING.md,
  CODE_OF_CONDUCT.md, issue templates (bug, detection proposal, false positive) and a pull
  request template.

### Changed
- Radar app: Inter and JetBrains Mono are self-hosted; small red text uses `--red-text`
  (at least 4.8:1 contrast) instead of `--red` (4.3:1).

## [1.0.0] - 2026-12-01

Phase 4, "Fight back". Offline gate passed on a fresh clone; lab runs are pending (lab
evidence: 0 of 13).

### Added
- Radar API (`daredevil serve`, `daredevil hosts`): the hunt window replayed frame by frame,
  with per-host sense lights (green, amber, red, grey) and status (ok, asleep, alert, blinded);
  read-only FastAPI routes; the bundled `demo` scenario by default.
- Radar view (`web/`): React, Vite, strict TypeScript and D3. A radial radar with sense rings,
  a pulsing blinded host, timeline replay with detection marks, a host panel and a case view
  with the Verdict case file. It is served by `daredevil serve`. CI runs ESLint, `tsc`, the
  Vite build and Playwright.
- Verdict (`daredevil verdict`, `/api/verdict/{case}`): case files with the senses that
  disagreed, the timeline, ATT&CK, containment through network and identity controls, and next
  queries. It uses Claude with read-only, case-scoped tools and structured output when an
  Anthropic key is set, and a rule-based builder otherwise or on failure (ADR 0012).
  Recommendations only.
- `daredevil demo`: the BUILD_PLAN §11 story, offline and labelled SIMULATED, with `--pace` for
  live talks.
- `daredevil detections catalog [--check]` generates `docs/detections.md`.
- Docs: architecture, detection catalog, threat model, 3-minute demo script, build report;
  Radar screenshots and a demo GIF.
- The `demo` fixture scenario: a laptop sleeps while WFP filters blind another host.

### Changed
- `verdict` config gains `mode` (auto, offline, live), `effort` and `max_field_chars`;
  `max_tokens` is now 16000.
- DD-008's Defender XDR rule also watches the Azure Monitor Agent service.
- CI holds `kingpin/guard.py` at 100% coverage, on top of the 85% gate.
- README, demo script and threat model reviewed for release readiness: PowerShell-compatible
  commands, a beat-by-beat demo plan with a terminal fallback, and LAB-PENDING and
  LIVE-PENDING labels wherever the text read as proven.

### Security
- Verdict treats telemetry as untrusted input. The system prompt frames bundle and tool
  fields as data, every string sent to the model is cut to `verdict.max_field_chars` (500),
  and suggested next queries must pass the read-only KQL check.
- The Radar API rejects requests whose Host header isn't `127.0.0.1`, `localhost` or the bind
  name, which blocks DNS rebinding from a web page.
- The threat model covers ingestion delay, identity-sense spoofing, AMA and DCR tampering,
  slow baseline poisoning, the limits of the Kingpin guard, evidence integrity and API key
  handling, each with a mitigation or an accepted residual.

### Pending lab validation
- Lab evidence: 0 of 13 detections run in the lab. Simulated fixture replay: 13 of 13
  (SIMULATED, not lab evidence).
- LAB-PENDING: the live demo in under 3 minutes, measuring ingestion lag per table, plus every
  Phase 1–3 lab item (Kingpin runs, 48 h of normal lab activity, `// VERIFY-IN-LAB` markers).
- LIVE-PENDING: Verdict with a real Anthropic key (tested with a fake client only), `run_kql`
  and the what-if against a real workspace.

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

[Unreleased]: https://github.com/danielguillaumont/daredevil/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/danielguillaumont/daredevil/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/danielguillaumont/daredevil/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/danielguillaumont/daredevil/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/danielguillaumont/daredevil/releases/tag/v0.1.0
