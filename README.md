<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/banner-light.svg" />
    <img src="docs/brand/banner-dark.svg" alt="Daredevil: silence is a signal" width="560" />
  </picture>
</p>

<h1 align="center">Daredevil</h1>

<p align="center"><strong>Attackers blind the EDR first. Daredevil hears the silence.</strong></p>

<p align="center">
  <a href="https://danielguillaumont.github.io/daredevil/"><strong>Project site</strong></a> ·
  <a href="https://danielguillaumont.github.io/daredevil/demo/"><strong>Live demo</strong></a> ·
  <a href="#get-started-in-a-minute">Get started</a> ·
  <a href="docs/detections.md">31 detections</a> ·
  <a href="docs/cli.md">Commands</a>
</p>

<p align="center">
  <a href="https://github.com/danielguillaumont/daredevil/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/danielguillaumont/daredevil/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/danielguillaumont/daredevil/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/danielguillaumont/daredevil?color=e5202e" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue" /></a>
  <a href="docs/scorecard-simulated.md"><img alt="Kingpin simulated scorecard" src="docs/img/kingpin-badge-simulated.svg" /></a>
  <a href="docs/scorecard.md"><img alt="Kingpin lab scorecard" src="docs/img/kingpin-badge.svg" /></a>
  <a href="docs/scorecard-recorded.md"><img alt="Recorded scorecard: detections firing on public recordings" src="docs/img/kingpin-badge-recorded.svg" /></a>
</p>

## In 30 seconds

- **The attack.** Before ransomware runs, attackers switch off the security sensor (the EDR).
  They **kill** it, **silence** it, **deceive** it or **erase** what it wrote. After that the
  EDR console looks calm, because the one thing that would raise the alarm can't speak.
- **The problem.** A blinded machine looks exactly like a laptop with its lid closed: the EDR
  has simply gone quiet.
- **The idea.** A sleeping machine is quiet *everywhere*. A blinded one keeps talking to the
  network, DNS, the domain and its own event logs. Daredevil watches those independent
  *senses* and flags the host whose EDR fell silent while the rest of it carried on.
  **Silence is a signal.**
- **What you get.** 31 open-source detections for **Microsoft Defender XDR and Sentinel**
  (KQL, Bicep, with Sigma where it fits), a Radar map of every host, a case file for each
  incident, and a safe lab harness that proves each rule fires. No agent to install.

![Radar replay of the demo day (SIMULATED — fixture replay, not lab evidence): a laptop sleeps and stays quiet, then WFP filters cut WIN11-LAB-02's EDR off, DD-003 and DD-001 fire, the host pulses red, and the Verdict case file opens](docs/img/radar-demo.gif)

*Above: the Radar replaying the bundled demo day. **SIMULATED — fixture replay, not lab
evidence.** Try it in your browser on the [live demo](https://danielguillaumont.github.io/daredevil/demo/).*

## Get started in a minute

Offline, on synthetic fixtures, with no Azure account. You need [uv](https://docs.astral.sh/uv/)
and git.

```powershell
git clone https://github.com/danielguillaumont/daredevil.git
cd daredevil
uv sync
uv run daredevil demo                                       # the 3-minute story
uv run daredevil hunt --offline tests/fixtures/blinded_wfp  # EDR silenced, host still busy: alert
uv run daredevil hunt --offline tests/fixtures/laptop_sleep # lid closed: no alert
```

Or with Docker: `docker run --rm ghcr.io/danielguillaumont/daredevil demo`.

Next steps: the [command reference](docs/cli.md) (Radar web view, coverage map, always-on
watch, MCP server, other EDRs), [deploying to Sentinel](deploy/README.md), and
[building the lab](lab/README.md).

## How it works

```mermaid
flowchart LR
    subgraph Host["Windows host (no Daredevil agent)"]
        EDR[MDE sensor]
        EL[Event logs]
        SM[Sysmon]
    end
    subgraph Net["Around the host"]
        NW[Firewall / network]
        DNS[DNS server]
        ID[Entra ID / AD]
    end
    EDR -->|Defender XDR connector| LA[(Sentinel /<br/>Log Analytics)]
    EL -->|AMA + DCR| LA
    SM -->|AMA + DCR| LA
    NW --> LA
    DNS --> LA
    ID --> LA
    LA -->|KQL analytics rules| Alerts[Sentinel incidents]
    LA -->|read-only queries| DD
    FX[(Offline fixtures)] --> DD
    subgraph DD["Daredevil service"]
        HB[Heartbeat<br/>sources quieter than baseline]
        TW[Tripwire<br/>controls touched]
        EC[Echolocation<br/>alive but EDR-silent]
        SC[Scent<br/>killer drivers]
    end
    DD --> Findings[Findings / cases]
    KP[Kingpin<br/>lab emulations] -.proves.-> Alerts
```

| Module | Question it answers | Detections |
|---|---|---|
| **Echolocation** | Is the host still active on network, DNS or identity while its EDR is silent? (flagship) | DD-001, DD-027 to DD-030 |
| **Heartbeat** | Has one of a host's sources gone quieter than its own baseline while the others carry on? | DD-002, DD-012, DD-026 |
| **Tripwire** | Did someone touch the controls used to blind sensors, or Daredevil itself? | DD-003 to DD-006, DD-008 to DD-011, DD-013 to DD-025, DD-031 |
| **Scent** | Is a known EDR killer or vulnerable driver on the box? | DD-007 |

Around them: **Radar** maps every host and the state of each sense (web UI and `hosts`),
**Verdict** writes the case file (rule-based offline; Claude with read-only tools is
⏳ LIVE-PENDING), **Watch** hunts on a schedule and alerts once per incident, and **Kingpin**
proves every rule in a lab. Vendor profiles cover CrowdStrike, SentinelOne, Sophos and Elastic
estates too ([platform](docs/platform.md)).

## Detections

✅ in the Sentinel and Defender columns means the query is written and checked offline (the
Sentinel rules build into Bicep). None has run in Sentinel or Defender XDR yet, and the KQL
carries `// VERIFY-IN-LAB` markers for every table, column or event ID still to confirm
(counts per detection in the [catalog](docs/detections.md)). Sigma rules are validated with
pySigma.

| ID | Detects | Family | ATT&CK | Sentinel | Defender | Sigma |
|---|---|---|---|---|---|---|
| [DD-001](detections/DD-001-blinded-host/README.md) | EDR silent while network, DNS, identity or the event log keep seeing the host | kill/silence | T1685 | ✅ | — | n/a (cross-sense) |
| [DD-002](detections/DD-002-heartbeat-gap/README.md) | One host-local source goes quiet while another keeps reporting | all four | T1685 | ✅ | — | n/a (baseline) |
| [DD-003](detections/DD-003-wfp-security-filter/README.md) | WFP block filter naming an EDR/AV binary (EDRSilencer-style) | silence | T1685, T1686.003 | ✅ | — | ✅ |
| [DD-004](detections/DD-004-fake-av-registered/README.md) | Unknown AV registered in Security Center, no install, Defender steps down | deceive | T1685 | ✅ | — | ✅ (subset) |
| [DD-005](detections/DD-005-rtp-disabled/README.md) | Defender real-time or related on-access protection turned off | deceive | T1685 | ✅ | ✅ | ✅ |
| [DD-006](detections/DD-006-tamper-blocked/README.md) | Tamper Protection blocked a change (fleet-wide policy conflicts dropped) | deceive | T1685 | ✅ | ✅ | ✅ |
| [DD-007](detections/DD-007-vulnerable-driver/README.md) | A known vulnerable or malicious driver loaded (file SHA256 on LOLDrivers, tagged when Microsoft's blocklist agrees) | kill | T1068, T1685 | ✅ | ✅ | SigmaHQ's LOLDrivers rule |
| [DD-008](detections/DD-008-security-service-stopped/README.md) | Security service disabled, stopped (not a restart or shutdown) or crashed | kill | T1685, T1489 | ✅ | ✅ | ✅ |
| [DD-009](detections/DD-009-log-cleared/README.md) | Security or other event log cleared | erase | T1685.005 | ✅ | ✅ | ✅ |
| [DD-010](detections/DD-010-audit-policy-weakened/README.md) | Success/failure auditing removed (noisy subcategories excepted) | erase | T1685.001 | ✅ | — | ✅ |
| [DD-011](detections/DD-011-sysmon-tampering/README.md) | Unknown Sysmon configuration or Sysmon stopped | erase | T1685 | ✅ | — | ✅ (subset) |
| [DD-012](detections/DD-012-channel-silenced/README.md) | One event channel far below its own baseline while other channels on the host keep logging | erase | T1685, T1685.001 | ✅ | — | — (absence, not an event) |
| [DD-013](detections/DD-013-edr-dns-tampering/README.md) | EDR cloud domains sinkholed, or vanishing from DNS after a hosts edit | silence | T1685 | ✅ | ✅ | ✅ (subset) |
| [DD-014](detections/DD-014-control-tag-self-applied/README.md) | A host tags itself `daredevil-ignore` (or the lab marker) to slip out of Daredevil | deceive | T1685, T1112 | ✅ | ✅ | ✅ (subset) |
| [DD-015](detections/DD-015-daredevil-content-tampered/README.md) | Daredevil's own analytics rules, DCR or watchlists disabled, deleted or rewritten | erase | T1685.002, T1685 | ✅ | — | n/a (Azure control plane) |
| [DD-016](detections/DD-016-edr-freeze/README.md) | WerFaultSecure started against a process by something outside Error Reporting (EDR-Freeze) | kill | T1685 | ✅ | ✅ | ✅ |
| [DD-017](detections/DD-017-bind-link-redirect/README.md) | Bind link API loaded outside System32 (EDR-Redir folder redirection) | deceive | T1685, T1574 | ✅ | ✅ | ✅ |
| [DD-018](detections/DD-018-installer-interrupted/README.md) | Security agent stopped during an install and never came back (bring your own installer) | kill | T1685, T1489 | ✅ | — | — (sequence and absence) |
| [DD-019](detections/DD-019-unapproved-security-agent/README.md) | A security product you don't run appears (bring your own EDR) | deceive | T1685, T1543.003 | ✅ | ✅ | ✅ (subset) |
| [DD-020](detections/DD-020-defender-exclusion-added/README.md) | Defender exclusion added; broad ones graded high | deceive | T1685, T1112 | ✅ | ✅ | ✅ (subset) |
| [DD-021](detections/DD-021-exclusion-recon/README.md) | Defender exclusions enumerated (`MpCmdRun -CheckExclusion`, reg query) | deceive | T1518.001 | ✅ | ✅ | ✅ |
| [DD-022](detections/DD-022-btr-driver-repurposed/README.md) | Defender's boot-time removal list staged by something else (BTR.sys abuse) | kill | T1685, T1112 | ✅ | ✅ | ✅ (subset) |
| [DD-023](detections/DD-023-safe-mode-boot/README.md) | Next boot set to safe mode, or a service registered to run there | kill | T1688, T1112 | ✅ | ✅ | ✅ (subset) |
| [DD-024](detections/DD-024-security-updates-frozen/README.md) | Defender intelligence removed, update setting disabled, or updates failing | silence | T1685 | ✅ | ✅ | ✅ (subset) |
| [DD-025](detections/DD-025-event-logging-registry-off/README.md) | Event logging switched off through the registry (MiniNt, EventLog disabled, log redirected, command lines off) | erase | T1685.001, T1112 | ✅ | ✅ | ✅ (subset) |
| [DD-026](detections/DD-026-telemetry-fading/README.md) | A sensor walked down over weeks (slow poisoning): last week under half of the three before while other senses held | silence | T1685 | ✅ | — | — (daily trend) |
| [DD-027](detections/DD-027-canary-unseen-by-edr/README.md) | The [canary task](deploy/canary/README.md)'s marked process start seen by Sysmon or 4688 but not by the EDR, beat after beat (selective blinding) | deceive/silence | T1685 | ✅ | — | — (cross-sense) |
| [DD-028](detections/DD-028-phantom-isolation/README.md) | Defender says the device is isolated, the DNS server still hears it resolve other names | deceive | T1685 | ✅ | — | — (platform action) |
| [DD-029](detections/DD-029-healthy-but-unheard/README.md) | EDR events silent while the sensor keeps reporting itself healthy | deceive/silence | T1685 | ✅ | — | — (baseline) |
| [DD-030](detections/DD-030-never-heard-host/README.md) | An inventory host other senses see that the EDR has never reported ([coverage map](docs/coverage.md)) | silence | T1685 | ✅ | — | — (absence) |
| [DD-031](detections/DD-031-machine-speed-blinding/README.md) | Three or more different blinding moves on one host within two minutes: an automated or agent-driven intrusion | kill/silence/deceive/erase | T1685 | ✅ | — | — (correlation) |

Each detection folder has `detection.yaml`, KQL, a Python `reference.py` that runs the same
logic over fixtures, scenario tests for the true positive and every listed false positive, a
`kingpin.yaml`, and a README with triage steps and a "To verify" list. ATT&CK IDs follow
ATT&CK v20.1 ([ADR 0010](docs/decisions/0010-attack-v20.md)); `detections validate` rejects
revoked IDs. Findings on one host within two hours are grouped into a **case** with one
timeline.

## If someone turns Daredevil against you

A detection tool is a target, and a map. Since v2 ([ADR 0014](docs/decisions/0014-watch-the-watcher.md),
[threat model §2](docs/threat-model.md#2-daredevil-turned-against-us-v2)):

| Attack on Daredevil | What stops it or shows it |
|---|---|
| A local admin tags their host `daredevil-ignore` | Tags suppress nothing; **DD-014** fires. Suppressions live in config, with an owner and an expiry |
| Disable a Daredevil rule, delete its DCR, edit its watchlist | **DD-015** on `SentinelAudit` and `AzureActivity` |
| Quietly weaken a rule file | `daredevil verify` against `detections/MANIFEST.sha256` (CI-enforced) |
| Read other hosts through Verdict (prompt injection) | `run_kql` must be bound to the case host, checked by a tokenizer that fails closed |
| Read the blind-spot map from the Radar API | Bearer token required off loopback; `serve` refuses to start without one |
| Spy through Daredevil's identity | Least-privilege role (`deploy/roles/daredevil-reader.json`) and a hash-chained log of every KQL statement sent |
| Edit the Kingpin audit trail | Hash chain; `daredevil audit verify` |

## Radar and Verdict

The Radar view replays the hunt window frame by frame. Each host is a node with a ring of six
sense segments: green at baseline, amber below it, red when silenced *and* explained by a
detection, grey when quiet. A blinded host pulses red; a sleeping laptop just greys out.

| Before the attack | Blinded vs asleep |
|---|---|
| ![Radar at 12:00, SIMULATED fixture replay: three hosts, every sense green](docs/img/radar-normal.png) | ![Radar at 15:00, SIMULATED fixture replay: WIN11-LAB-02 blinded with a red EDR segment, WIN11-LAB-01 asleep](docs/img/radar-blinded.png) |

Clicking a case opens the **Verdict** case file: the timeline, which senses disagreed,
ATT&CK, and containment that assumes the EDR can't act (network quarantine, identity session
revocation), plus evidence preservation and the next KQL queries.

![Verdict case file, SIMULATED fixture replay: headline, sense states, recommended containment and timeline](docs/img/radar-case.png)

The case files in the demo and the screenshots come from the rule-based builder. With
`ANTHROPIC_API_KEY` set, Verdict asks Claude instead (`verdict.model`, default
`claude-sonnet-5-5`), with read-only tools, a structured-output schema and untrusted-data
framing for telemetry. The timeline always comes from the case, and nothing it recommends is
executed. If the call fails, the rule-based builder takes over
([ADR 0012](docs/decisions/0012-verdict-loop.md); prompt-injection risks in the
[threat model](docs/threat-model.md#verdict-ai-case-file)). **⏳ LIVE-PENDING:** the model
path is tested with a scripted fake client only and has not called the real API yet.

## Kingpin: prove it, don't claim it

Every detection has a lab emulation written for it. Each one saves state first, uses
built-in Windows tooling and ships a `revert.ps1`. The exceptions: replays (KP-DECEIVE-WSC and,
since v3, the EDR-Freeze, bind link, installer, rogue agent, BTR and update-freeze
techniques, and since v7 the canary, isolation and healthy-but-unheard techniques) inject
recorded-shape telemetry instead of running an EDR-breaking tool
([ADR 0003](docs/decisions/0003-wsc-replay.md), [ADR 0015](docs/decisions/0015-new-blindings.md)),
and KP-KILL-DRIVER needs a benign, self-built, test-signed driver, shipped as source only. No emulation or revert has run on a
real host yet.

**Lab evidence so far: 0 of 31 detections have been run in the lab.** An Azure lab was built
and torn down in December 2026 before any Kingpin run ([ADR 0023](docs/decisions/0023-azure-lab.md));
`lab/azure/New-DaredevilAzureLab.ps1` rebuilds it. Everything above is proven against
fixtures only, which is why every offline result says *simulated*.

| Scorecard | What it is | Result |
|---|---|---|
| [Lab](docs/scorecard.md) | Built only from evidence real runs wrote to [`docs/evidence/`](docs/evidence/README.md) | 0 of 31 run in lab |
| [Simulated](docs/scorecard-simulated.md) | **SIMULATED — fixture replay, not lab evidence**: each detection's offline proof scenario | 31 of 31 detected |
| [Recorded](docs/scorecard-recorded.md) | **RECORDED**: public recordings of real attacks made by someone else ([OTRF](https://github.com/OTRF/Security-Datasets), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)), pinned by SHA-256 and replayed offline | 5 of 31 fire on 11 recordings |

`daredevil kingpin all --host WIN11-LAB-02` is built to run the full loop for every
technique: guard, VM checkpoint (Hyper-V or an Azure disk snapshot), `emulate.ps1` over PowerShell remoting, poll Sentinel
for the expected alert, `revert.ps1`, restore the checkpoint, write evidence, regenerate the
scorecard. The revert and the restore run even when the emulation or the polling fails. So
far the runner is tested with a fake executor, a fake poller and fake clocks
(⏳ LAB-PENDING).

Safety is enforced in code, not by convention ([ADR 0009](docs/decisions/0009-kingpin-guard.md)):

- Kingpin runs a technique only on a host that is in `kingpin.allowed_hosts` **and** carries
  the registry lab marker (`HKLM\SOFTWARE\Daredevil\Lab = 1`). Since v2 the `daredevil-lab`
  device tag alone is not enough, because a device can set its own tag
  ([ADR 0014](docs/decisions/0014-watch-the-watcher.md)). It never targets the machine it runs
  on, and there is no `--force`.
- It refuses techniques without a `revert.ps1`, and logs every decision to
  `kingpin/audit.jsonl`, hash-chained so `daredevil audit verify` shows a removed or edited
  line. On the host, every emulate and revert script checks the lab
  computer name and the registry marker again before it changes anything.
- No real vulnerable drivers, EDR killers or WFP-API tools. BYOVD is emulated with a benign,
  self-built test driver.
- Lab scripts are checked by PSScriptAnalyzer and Pester tests that mock every
  system-changing cmdlet.

## Project layout

```
src/daredevil/   CLI, config, models, sources, senses, detections, correlate, radar, verdict, kingpin
detections/      DD-XXX-*/ detection content (YAML, KQL, Sigma, reference.py, README)
deploy/          Bicep: DCR, generated analytics rules, Radar v0 workbook
web/             Radar view (React, Vite, TypeScript strict, D3) + Playwright checks
lab/             Hyper-V and Azure lab builds, onboarding, Kingpin emulations, Pester tests
recorded/        public recordings pinned by URL and SHA-256 (catalog only; downloads are cached, not stored)
tests/           unit + scenario tests, fixtures and their generator, live parity (opt-in)
docs/            architecture, detection catalog, threat model, demo script, ADRs, scorecards
```

## Documentation

| Doc | What |
|---|---|
| [Command reference](docs/cli.md) | Every command, offline and live |
| [Architecture](docs/architecture.md) | Senses, data flow, the four forms of a detection, the Kingpin loop |
| [Detection catalog](docs/detections.md) | All 31 detections, generated from the detection folders |
| [Threat model](docs/threat-model.md) | How an attacker would evade Daredevil, turn it against you, and the risks it adds |
| [Roadmap](ROADMAP.md) | v2 to v10, and the [hostile review of v1](docs/critique-v1.md) it answers |
| [Watch](docs/watch.md) | Always-on mode: incidents, escalation, outputs, exit codes, host groups, running it as a service |
| [Coverage map](docs/coverage.md) | Expected-host inventory, per-host sense coverage, rule health, the ATT&CK Navigator layer |
| [Agents and evals](docs/mcp.md) | The read-only MCP server, the Verdict eval harness and the prompt-injection corpus |
| [Platform](docs/platform.md) | EDR vendor profiles, the NDJSON source and mappings, the container image, SBOM and provenance |
| [Demo script](docs/demo.md) | The 3-minute interview walkthrough |
| [Decisions](docs/decisions/README.md) | Architecture decision records |
| [Build report](docs/BUILD_REPORT.md) | What was built, test numbers, and what is still lab-pending |
| [Brand](docs/brand/BRAND.md) | The sonar identity, colour tokens and type |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md) | How to help, how to report a vulnerability, and the safety posture |

## Development

```powershell
uv sync; uv run pre-commit install
uv run ruff check .; uv run ruff format --check .; uv run mypy src; uv run pytest

# Radar view: lint, types, build, then Playwright (installs Chromium once)
Push-Location web
npm.cmd run lint; npm.cmd run typecheck; npm.cmd run build
npx.cmd playwright install chromium; npx.cmd playwright test
Pop-Location

# Project site (landing page + static demo, ADR 0013): export the data, build, smoke-test
uv run daredevil export site
Push-Location web
npm.cmd run build:site; npm.cmd run test:site
Pop-Location

# PowerShell 7: static analysis, then the Pester tests (every system-changing cmdlet is
# mocked; nothing under lab/ runs for real). Once: Install-Module PSScriptAnalyzer, Pester -Scope CurrentUser
pwsh -NoProfile -File ./lab/tools/Invoke-LabLint.ps1
pwsh -NoProfile -Command "Invoke-Pester -Path ./lab/tests"
```

## License

Apache-2.0. Copyright 2026 Daniel Guillaumont.
