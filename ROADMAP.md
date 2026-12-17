# Daredevil roadmap: v2 to v10

v1.0 proved the idea on synthetic data: when the EDR goes quiet while the network, DNS and
identity still see the host, the host has been blinded. The road to v10 keeps that idea and
removes every good reason to dismiss it. The reasons are in the
[hostile review of v1](docs/critique-v1.md); each release below names the findings it closes.

Every release keeps the project's rules: offline first, a test for every detection, no
EDR-killing code, Kingpin lab-only, Verdict read-only, `VERIFY-IN-LAB` wherever a telemetry
fact is not yet confirmed, and no "proven" claim without evidence of that tier.

| Release | Theme | Closes | Headline |
|---|---|---|---|
| v2.0 | Watch the watcher | 2.2, 2.3, 2.4 | Daredevil can't be switched off, read or spoofed quietly |
| v3.0 | New blindings | 2.6 | 9 detections for the 2025–2026 playbook |
| v4.0 | Real-world proof | 2.1 | Public recordings of real attacks replayed through every rule |
| v5.0 | Always on | 2.7 | `daredevil watch`: state, escalation, notifications |
| v6.0 | Stronger baselines | 2.8 | Long-horizon and peer baselines, ingestion lag, device-ID identity |
| v7.0 | Canaries and contradictions | 2.5 | Catch an EDR that lies, not only one that's silent |
| v8.0 | Coverage map | 2.7 | Never-seen hosts, per-host coverage, rule health, ATT&CK layer |
| v9.0 | Agentic SOC | 2.10 | MCP server, Verdict evals and injection red team, machine-speed blinding |
| v10.0 | Platform | 2.9 | Multi-vendor EDR profiles, generic source, signed releases, SBOM |

## v2.0 Watch the watcher

If someone turned Daredevil against us, what would they do? Exempt their host, switch off
the rules, read the workspace through Daredevil's identity, read the blind-spot map, forge
evidence or quietly weaken a rule. v2 makes each of those visible or impossible.

- **Suppression only from config.** `daredevil-ignore` in telemetry no longer suppresses;
  it raises **DD-014** (a host asked to be ignored). Config suppressions need an owner, a
  reason and an expiry, and expired ones stop working and are reported.
- **DD-015 Daredevil content or collection tampered**: an analytics rule disabled or
  deleted, a data collection rule edited or deleted, a watchlist changed
  (`SentinelAudit`, `AzureActivity`).
- **Content integrity**: `daredevil verify` checks every detection file against a hash
  manifest (`detections/MANIFEST.sha256`); CI keeps it current, so a changed rule is a
  reviewed change.
- **Tamper-evident audit**: Kingpin's audit log and a new query audit log are hash-chained;
  `daredevil audit verify` finds a removed or edited line.
- **Radar API auth**: a bearer token (`DAREDEVIL_API_TOKEN`) is required on every API route
  when bound off loopback, and the server refuses to start without one there.
- **`run_kql` host-scoped by a parser**: Verdict's free query must filter to the case's host,
  checked by a KQL tokenizer, not a regex.
- **Least privilege**: a custom Azure role (`deploy/roles/daredevil-reader.json`) and
  table-level read guidance.
- **Kingpin guard**: `kingpin.require_registry_marker` (default on): a Defender device tag,
  which a local admin can set on the device itself, is no longer enough.
- Hermetic tests: the Sigma check no longer downloads D3FEND data.

## v3.0 New blindings

| ID | Detects | Source research |
|---|---|---|
| DD-016 | EDR-Freeze: `WerFaultSecure.exe` started outside Windows Error Reporting, aimed at a security process | Zero Salarium, Elastic, Binary Defense |
| DD-017 | Bind-link redirection of a security product's folders (EDR-Redir, EDRStartupHinder) | Zero Salarium, Cyber Security News |
| DD-018 | Bring Your Own Installer: an EDR install or upgrade starts, the agent stops, and no agent comes back | Aon / LevelBlue |
| DD-019 | A second, unapproved security agent installed (Bring Your Own EDR) | Akamai |
| DD-020 | Defender exclusion added for a broad or user-writable path | Microsoft, The DFIR Report |
| DD-021 | Reconnaissance of the EDR's configuration and exclusions | InfoGuard, public tradecraft |
| DD-022 | Defender's remediation driver repurposed (`:changelist` stream on a `.sys`) | Check Point Research |
| DD-023 | Next boot forced into safe mode, or a service added to the safe-boot list | Ransomware playbooks (ESET) |
| DD-024 | Protection frozen: signature or platform updates stopped while the host is active | Anthropic threat report (GTG-20006) |

Each ships reference code, Sentinel KQL, Defender KQL where it applies, Sigma where it
fits, a true-positive scenario and every false positive listed, a README with sources and a
"To verify" list. Kingpin gains reversible emulations where a built-in cmdlet can do it
(exclusions, safe-boot flag, reconnaissance) and replays where it can't (EDR-Freeze, bind
links, BYOI, BYOEDR, BTR), because the project never ships EDR-killing tools.

## v4.0 Real-world proof

- `daredevil import otrf|evtx`: convert OTRF Security-Datasets JSON and Windows EVTX files
  into Daredevil events.
- A pinned catalog of public recordings (URL, SHA-256, licence) with the detections each
  should and should not trigger; `daredevil recorded fetch` downloads and verifies them.
- A third evidence tier, **RECORDED (public dataset replay, not our lab)**, with its own
  scorecard and badge, kept apart from SIMULATED and lab.
- An "also fired" column per recording: what each detection did on data it wasn't written
  for, read as a second signal or a false positive.
- Shipped 2026-12-17: 11 recordings, 5 detections proven, and **DD-025** (logging switched off
  through the registry), written for the gap the recordings exposed. Later DD numbers shift
  by one.

## v5.0 Always on

- `daredevil watch`: hunt on an interval, keep state (SQLite), deduplicate findings across
  runs, escalate severity the longer a host stays blind, emit a heartbeat of its own.
- Outputs: JSON lines, webhook (generic, Slack, Teams) and syslog/CEF, each tested offline.
- Host groups with their own thresholds (servers stricter than laptops), from config.
- Exit codes for CI and schedulers.
- Shipped 2026-12-17: `daredevil watch run|replay|status|test`, see [docs/watch.md](docs/watch.md).

## v6.0 Stronger baselines

- Long-horizon check: this week's slot against the last four weeks, so slow poisoning shows.
- Peer baseline: a host against the median of its group, so a host that never had a good
  baseline still has a reference.
- A floor that never falls to zero: a slot that was eligible can't silently stop being
  eligible.
- Ingestion lag: windows judged on `ingestion_time()` with a configurable offset;
  `daredevil lag` measures it per table.
- Identity keyed on device ID (Entra and Defender) when present, name only as fallback.
- Shipped 2026-12-17, with **DD-026 Telemetry fading** for the slow-poisoning check (later
  DD numbers shift by one).

## v7.0 Canaries and contradictions

- **Canaries**: a benign scheduled task (GPO-deployable PowerShell, no Daredevil agent)
  writes a marker process and file every N minutes. **DD-027**: Sysmon or Security saw the
  canary and the EDR did not, so the EDR is selectively blind. Missing everywhere means the
  host is off, and that is not an alert.
- **DD-028 Phantom isolation**: Defender reports the device as isolated, but the network
  sense keeps seeing it talk to non-Defender destinations.
- **DD-029 Healthy but unheard**: the sensor reports `Active` while its event volume has
  collapsed against every other sense.
- Shipped 2026-12-17. The canary starts a marked no-op `cmd.exe` (no file), and DD-028 uses
  the corporate DNS log as the outside witness, reading isolation from the Defender API
  read-only ([ADR 0019](docs/decisions/0019-canaries-and-contradictions.md)).

## v8.0 Coverage map

- `daredevil coverage`: an expected-host inventory (CSV or Entra export) against what each
  sense actually sees. **DD-030** flags hosts that are expected but have never reported on
  the EDR sense.
- Rule health: for each detection, are its tables present and fresh (inspired by deadair)?
- Exports: JSON, Markdown, and an ATT&CK Navigator layer of what is detected and proven at
  which evidence tier.
- Shipped 2026-12-17 ([ADR 0020](docs/decisions/0020-coverage-map.md),
  [docs/coverage.md](docs/coverage.md)).

## v9.0 Agentic SOC

- `daredevil mcp`: a read-only MCP server (hosts, findings, cases, coverage, case files) so
  Claude, Security Copilot agents or Sentinel's MCP tools can use Daredevil.
- Verdict evaluation harness: golden cases scored for facts, ATT&CK and containment, and an
  injection corpus of attacker-controlled telemetry; runs in CI with a scripted model and on
  demand against a real one.
- **DD-031 Machine-speed blinding**: three or more different blinding moves on one host
  within two minutes, the tempo of an automated or agent-driven intrusion.
- Shipped 2026-12-17 ([ADR 0021](docs/decisions/0021-agentic-soc.md),
  [docs/mcp.md](docs/mcp.md)).

## v10.0 Platform

- Vendor profiles for CrowdStrike Falcon, SentinelOne, Sophos, Elastic Defend, Trellix and
  others (processes, services, drivers, cloud domains), used by every Tripwire rule.
- A generic NDJSON source, so any SIEM export (Splunk, Elastic, Chronicle) can be replayed.
- A container image, release SBOM (CycloneDX) and build provenance attestations.
- A final build report covering v2 to v10.
- Shipped 2026-12-17 ([ADR 0022](docs/decisions/0022-platform.md),
  [docs/platform.md](docs/platform.md), [build report](docs/BUILD_REPORT.md)). Vendor profiles
  cover CrowdStrike, SentinelOne, Sophos and Elastic (Trellix and others are in the catalog);
  the generic source reads ECS and Splunk exports.
