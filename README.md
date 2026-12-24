<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/banner-light.svg" />
    <img src="docs/brand/banner-dark.svg" alt="Daredevil: silence is a signal" width="560" />
  </picture>
</h1>

<p align="center">
  <strong>Attackers blind the EDR first. Daredevil hears the silence.</strong><br />
  Open-source Microsoft Sentinel and Defender XDR detections for attacks on the EDR itself.
</p>

<p align="center">
  <a href="https://github.com/danielguillaumont/daredevil/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/danielguillaumont/daredevil/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/danielguillaumont/daredevil/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/danielguillaumont/daredevil?color=e5202e" /></a>
  <a href="docs/scorecard.md"><img alt="Kingpin lab: 5 of 31 detections verified so far" src="docs/img/kingpin-badge.svg" /></a>
  <a href="pyproject.toml"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776ab" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue" /></a>
</p>

<p align="center">
  <a href="https://danielguillaumont.github.io/daredevil/demo/"><strong>Live demo</strong></a> ·
  <a href="https://danielguillaumont.github.io/daredevil/"><strong>Project site</strong></a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/detections.md">Detection catalog</a> ·
  <a href="docs/architecture.md">Architecture</a>
</p>

<table align="center">
  <tr>
    <th width="50%">A sleeping laptop</th>
    <th width="50%">A blinded host</th>
  </tr>
  <tr>
    <td valign="top"><img src="docs/img/monitor-asleep.png" alt="Asleep: at 14:00 the lid closes and all six senses go quiet together. No alert." /></td>
    <td valign="top"><img src="docs/img/monitor-blinded.png" alt="Blinded: at 14:02 a firewall rule cuts the EDR off. The EDR goes silent while event logs, Sysmon, network, DNS and identity keep talking. DD-001 alerts." /></td>
  </tr>
</table>

<p align="center"><sub>In the EDR console these two machines look the same. Illustration, not live data.</sub></p>

## What it is

Before ransomware runs, attackers switch off the endpoint sensor. The console then goes calm,
because the one thing that would raise the alarm can't speak.

Daredevil cross-checks six independent **senses**: EDR, Windows event logs, Sysmon, network, DNS
and identity. A sleeping machine is quiet everywhere. A blinded one keeps talking to everything
except its EDR, and that contradiction is the alert.

## Highlights

- **31 detections as code.** Sentinel KQL for all 31, Defender XDR hunting queries for 16 and
  Sigma rules for 19, mapped to MITRE ATT&CK and deployed with Bicep.
- **Finds the silence, not only the tool.** The flagship rule needs no knowledge of *how* the EDR
  was blinded. Targeted rules cover known techniques such as EDRSilencer-style WFP filters,
  EDR-Freeze and vulnerable drivers.
- **Purple-team harness built in.** Kingpin runs safe, reversible emulations on lab hosts, waits
  for the Sentinel alert, reverts, and writes the evidence.
- **Radar and case files.** A web view of every host's senses, and a case file with a timeline,
  ATT&CK mapping and containment advice that assumes the EDR can't act.
- **No Daredevil agent.** It reads the telemetry your existing tools already send to Sentinel. The offline demo
  needs no Azure account.

![Radar replay of the demo day: a laptop sleeps and stays quiet, then WFP filters cut WIN11-LAB-02's EDR off, DD-003 and DD-001 fire, the host pulses red, and the case file opens](docs/img/radar-demo.gif)

<p align="center"><sub>The Radar replaying the bundled demo day. <strong>SIMULATED — fixture replay, not lab evidence.</strong> <a href="https://danielguillaumont.github.io/daredevil/demo/">Try it in your browser</a>.</sub></p>

## Quickstart

You need [uv](https://docs.astral.sh/uv/) and git. Everything here runs offline on synthetic
telemetry.

```bash
git clone https://github.com/danielguillaumont/daredevil.git
cd daredevil
uv sync
uv run daredevil demo                                        # the full story, in the terminal
uv run daredevil hunt --offline tests/fixtures/blinded_wfp   # EDR silenced, host still busy: alert
uv run daredevil hunt --offline tests/fixtures/laptop_sleep  # lid closed: no alert
```

Or with Docker:

```bash
docker run --rm ghcr.io/danielguillaumont/daredevil demo
```

**Next:** [all commands](docs/cli.md) · [deploy to Sentinel](deploy/README.md) ·
[build the lab](lab/README.md)

## How it works

```mermaid
flowchart LR
    subgraph Senses["Six independent senses"]
        direction TB
        EDR[EDR]
        HOST[Event logs · Sysmon]
        NET[Network · DNS · Identity]
    end
    EDR --> LA[(Microsoft Sentinel)]
    HOST --> LA
    NET --> LA
    LA -->|KQL analytics rules| AL[Incidents]
    LA -->|read-only queries| DD[Daredevil engines]
    DD --> RV[Radar · case files]
    KP[Kingpin lab emulations] -.->|verify| AL
```

| Engine | The question it answers |
|---|---|
| **Echolocation** | Is the host active on the network, DNS or identity while its EDR is silent? |
| **Heartbeat** | Did one source go quieter than its own baseline while the others carried on? |
| **Tripwire** | Did someone touch the controls used to blind a sensor, or Daredevil itself? |
| **Scent** | Did a known vulnerable or EDR-killing driver load? |

The [architecture guide](docs/architecture.md) covers the data flow and design. Vendor profiles
extend the offline engine to [CrowdStrike, SentinelOne, Sophos and Elastic](docs/platform.md).

## Detections

Four ways to blind an EDR, all covered:

| Family | What the attacker does | Examples |
|---|---|---|
| **Kill** | Stops the sensor | [Vulnerable driver loaded](detections/DD-007-vulnerable-driver/README.md) · [Security service stopped](detections/DD-008-security-service-stopped/README.md) · [EDR-Freeze](detections/DD-016-edr-freeze/README.md) |
| **Silence** | Cuts it off from its cloud | [Blinded host](detections/DD-001-blinded-host/README.md) · [WFP filter on the EDR](detections/DD-003-wfp-security-filter/README.md) · [EDR domains sinkholed](detections/DD-013-edr-dns-tampering/README.md) |
| **Deceive** | Feeds it a lie | [Fake antivirus registered](detections/DD-004-fake-av-registered/README.md) · [Defender exclusion added](detections/DD-020-defender-exclusion-added/README.md) · [Phantom isolation](detections/DD-028-phantom-isolation/README.md) |
| **Erase** | Removes what it wrote | [Event log cleared](detections/DD-009-log-cleared/README.md) · [Audit policy weakened](detections/DD-010-audit-policy-weakened/README.md) · [Sysmon tampering](detections/DD-011-sysmon-tampering/README.md) |

Every detection ships with its queries, a Python reference implementation, tests for the attack
and for each listed false positive, a Kingpin emulation and triage steps. **[Browse all 31 in the
catalog](docs/detections.md)**.

## Validation status

A rule counts as **lab-verified** only when a real emulation on a real host raised its alert in
Microsoft Sentinel. Each tier has its own scorecard, and they are never mixed.

| Tier | What it shows | Result |
|---|---|---|
| [**Lab-verified**](docs/scorecard.md) | Emulated on a Windows Server 2022 VM in Azure with Defender for Endpoint; the alert arrived in Sentinel | **5&nbsp;of&nbsp;31** |
| [**Recorded attacks**](docs/scorecard-recorded.md) | The Python logic fires on public attack recordings made by other people | **5&nbsp;of&nbsp;31** |
| [**Tested offline**](docs/scorecard-simulated.md) | Fires on synthetic attack telemetry (SIMULATED — fixture replay, not lab evidence) | **31&nbsp;of&nbsp;31** |

The five lab-verified detections, each with a committed [evidence file](docs/evidence/README.md):

| Detection | Emulation | Time to alert |
|---|---|---|
| [DD-006](detections/DD-006-tamper-blocked/README.md) Tamper Protection blocked a change | KP-DECEIVE-TAMPER | 10.3 min |
| [DD-009](detections/DD-009-log-cleared/README.md) Event log cleared | KP-ERASE-LOG | 9.8 min |
| [DD-010](detections/DD-010-audit-policy-weakened/README.md) Audit policy weakened | KP-ERASE-AUDIT | 10.5 min |
| [DD-020](detections/DD-020-defender-exclusion-added/README.md) Defender exclusion added | KP-DECEIVE-EXCLUSION | 9.7 min |
| [DD-021](detections/DD-021-exclusion-recon/README.md) Defender exclusions enumerated | KP-DECEIVE-RECON | 54.0 min |

> [!NOTE]
> The other 26, including the flagship DD-001, are implemented and tested offline but **not yet
> lab-verified**. All 31 Sentinel queries run in a real workspace. The Defender XDR hunting
> queries have not been run there yet. Table, column and event names still to confirm carry a
> `VERIFY-IN-LAB` marker in the KQL.

## Radar and case files

The Radar draws each host as a ring of six senses. A blinded host pulses red; a sleeping one greys
out. Opening a case shows which senses disagreed, the timeline, evidence to preserve, and
containment through the network and identity, because a blinded agent can't hear an isolate command.

![Case file, SIMULATED fixture replay: headline, sense states, recommended containment and timeline](docs/img/radar-case.png)

Case files are rule-based by default. An optional AI mode uses read-only tools and treats all
telemetry as untrusted. It has been tested with a scripted client, not yet with a live model
([design](docs/decisions/0012-verdict-loop.md)).

## Security by design

- **Lab hosts only.** Kingpin needs a host to be on the allow-list *and* carry a registry marker.
  There is no `--force` flag ([ADR 0009](docs/decisions/0009-kingpin-guard.md)).
- **Reversible emulations.** The runner refuses any technique without a `revert.ps1`, and the
  repository contains no real vulnerable drivers or EDR killers.
- **It watches itself.** Disabling a Daredevil rule or tampering with its data collection is a
  detection too, and CI checks every rule file against a hash manifest.
- **Recommends, never acts.** Queries are read-only, and no containment runs automatically.
- **Tamper-evident.** Lab runs and the KQL Daredevil sends go to hash-chained audit logs.

The [threat model](docs/threat-model.md) covers how an attacker would evade Daredevil or turn it
against its owner.

## Built with

| Area | Stack |
|---|---|
| Detection engineering | KQL, Sigma, MITRE ATT&CK, Microsoft Sentinel, Defender XDR, Sysmon |
| Service and CLI | Python 3.12, Pydantic, FastAPI, Typer, `mypy --strict` |
| Web | TypeScript, React, D3, Vite, Playwright |
| Infrastructure and lab | Bicep, PowerShell 7, Azure, Hyper-V, Docker |
| Quality and supply chain | 700+ offline tests, Pester, CodeQL, GitHub Actions, SBOM and provenance attestations |

## Documentation

| Start here | Go deeper |
|---|---|
| [Command reference](docs/cli.md) | [Architecture](docs/architecture.md) and [decision records](docs/decisions/README.md) |
| [Detection catalog](docs/detections.md) | [Threat model](docs/threat-model.md) |
| [Deploy to Sentinel](deploy/README.md) | [Coverage map](docs/coverage.md) and [always-on watch](docs/watch.md) |
| [Build the lab](lab/README.md) | [EDR vendor profiles](docs/platform.md) and [MCP server](docs/mcp.md) |
| [3-minute demo script](docs/demo.md) | [Build report](docs/BUILD_REPORT.md), [roadmap](ROADMAP.md) and [changelog](CHANGELOG.md) |

<details>
<summary><strong>Repository layout</strong></summary>

```text
src/daredevil/   CLI, engines, sources, correlation, Radar API, Verdict, Kingpin runner
detections/      One folder per detection: YAML, KQL, Sigma, reference.py, README
deploy/          Bicep for the analytics rules, data collection rule and workbook
web/             Radar view and project site
lab/             Hyper-V and Azure lab builds, Kingpin emulations, Pester tests
recorded/        Catalog of public attack recordings, pinned by SHA-256
tests/           Unit and scenario tests, with generated fixtures
docs/            Architecture, threat model, decision records, scorecards, evidence
```

</details>

<details>
<summary><strong>Development checks</strong></summary>

```bash
uv sync && uv run pre-commit install
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run pytest

# Radar view and project site
cd web && npm ci
npm run lint && npm run typecheck && npm run build
npx playwright install chromium && npx playwright test
uv run daredevil export site && npm run build:site && npm run test:site
cd ..

# Lab scripts (PowerShell 7; every system-changing cmdlet is mocked)
pwsh -NoProfile -File ./lab/tools/Invoke-LabLint.ps1
pwsh -NoProfile -Command "Invoke-Pester -Path ./lab/tests"
```

</details>

## Contributing

Detection ideas and false-positive reports are welcome. See [CONTRIBUTING](CONTRIBUTING.md), and
report vulnerabilities through [SECURITY](SECURITY.md).

## License

[Apache-2.0](LICENSE). Built by [Daniel Guillaumont](https://github.com/danielguillaumont).
