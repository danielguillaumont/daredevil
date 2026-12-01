# Build report

How Daredevil v1.0.0 was built, what was checked, and what is still waiting for a lab or a
live workspace. Everything here was run on a Windows 11 developer laptop that is **not** a
lab host, with no Azure workspace and no Anthropic API key. That is why every detection result
below is a fixture replay.

> **Lab evidence: 0 of 13 detections have been run in the lab.** Offline, each detection's
> proof scenario fires: 13 of 13, **SIMULATED — fixture replay, not lab evidence**
> ([lab scorecard](scorecard.md), [simulated scorecard](scorecard-simulated.md)).

## Phases

| Phase | Release | PR | Commits | pytest | Highlights |
|---|---|---|---|---|---|
| 0 + 1: Hear the silence | [v0.1.0](https://github.com/danielguillaumont/daredevil/releases/tag/v0.1.0) | [#1](https://github.com/danielguillaumont/daredevil/pull/1) | 21 | 173 | Scaffold, models, fixture generator, registry and scenario harness, Heartbeat + DD-002, DD-005, DD-009, Log Analytics source, `doctor`, Bicep deploy, Kingpin guard, lab scripts |
| 2: Tripwires | [v0.2.0](https://github.com/danielguillaumont/daredevil/releases/tag/v0.2.0) | [#2](https://github.com/danielguillaumont/daredevil/pull/2) | 18 | 264 | Security products catalog, DD-003/004/006/008/010/011/013, 7 Kingpin techniques, case correlation, Sigma export, ATT&CK v20.1 snapshot |
| 3: See without eyes | [v0.3.0](https://github.com/danielguillaumont/daredevil/releases/tag/v0.3.0) | [#3](https://github.com/danielguillaumont/daredevil/pull/3) | 9 | 325 | Host identity, Echolocation + DD-001, Scent + DD-007, DD-012, KP-KILL-DRIVER (source only), KP-ERASE-ETW, `kingpin run/all`, scorecards |
| 4: Fight back | v1.0.0 | #4 | 26 | 364 | Radar API and web view, Verdict, `daredevil demo`, docs, screenshots and GIF |

The pytest counts come from `pytest --collect-only` at each tag (the 3 opt-in live tests are
excluded). Commit counts exclude merge commits.

## Checks at v1.0.0

| Check | Result |
|---|---|
| pytest (offline suite) | ubuntu-latest: 364 passed, 3 deselected (the opt-in live tests), none skipped. windows-latest: 364 passed, 3 deselected, none skipped |
| Coverage, total (statements and branches, `src/daredevil` and `detections/`) | 92% (4055 statements, 254 missed; 1082 branches, 85 partial), the same on both OSes |
| Coverage gate: `senses/`, `detections/` (package and the 13 `reference.py`), `kingpin/guard.py` (≥ 85%) | 97% (1309 statements, 28 missed). Per file: senses `echolocation` 99%, `heartbeat` 100%, `scent` 96%, `tripwire` 98%; detections `context` 100%, `registry` 99%, `runner` 97%, `reference.py` files 89% to 100%. A per-directory total is not reported |
| `kingpin/guard.py` | 100% (110 statements, 26 branches, none missed), enforced by its own `--fail-under=100` gate |
| ruff, ruff format, mypy `--strict` on `src/` | clean |
| PSScriptAnalyzer on `lab/` | clean (CI, pwsh 7) |
| Pester (every system-changing cmdlet mocked) | 107 passed, 0 failed, 0 skipped |
| Radar view | ESLint, strict `tsc`, Vite build, 4 Playwright checks of the demo story |
| Detection schema, Sigma (pySigma), scorecards, fixtures, catalog | all `--check`s pass in CI |
| `daredevil deploy sentinel --what-if` | 13 analytics rules generated; `bicep build` ok |
| Fresh clone (`uv sync`, `uv run daredevil demo`, `npm ci && npm run build`) | passes, with `DAREDEVIL_WORKSPACE_ID` and `ANTHROPIC_API_KEY` unset |

Figures are from the final CI run of PR #4 (run 46691552388, commit `063738f`). CI runs on ubuntu-latest and windows-latest (pytest), windows-latest (PowerShell) and
ubuntu-latest (lint, Bicep, web).

## What is still pending

Each item is also listed under its phase in [`BUILD_PLAN.md`](../BUILD_PLAN.md).

### ⏳ LAB-PENDING (needs the Hyper-V lab with MDE P2 and Sentinel)

- [ ] Build the lab (`lab/README.md`): WIN11-LAB-01, WIN11-LAB-02 (and SRV22-LAB-DC), onboard MDE, AMA, Sysmon and audit policy, and set the lab marker.
- [ ] `daredevil kingpin all --host WIN11-LAB-02` (and LAB-01 for KP-DECEIVE-RTP): 13 of 13 detected in Sentinel, with evidence in `docs/evidence/` and a regenerated lab scorecard.
- [ ] Ingest the KP-DECEIVE-WSC replay, then build, test-sign and register `ddtest.sys` for KP-KILL-DRIVER following its README. The repository ships source only.
- [ ] 48 h of real lab activity with sleeping and rebooting VMs: no DD-001 findings. Today this is proven on the generated `normal_48h` fixture only.
- [ ] Resolve every `// VERIFY-IN-LAB` marker (counts per detection in the [catalog](detections.md); details in each detection's README under "To verify").
- [ ] The live demo in under 3 minutes ([`docs/demo.md`](demo.md)).
- [ ] Measure ingestion lag per table (Defender connector vs AMA) and size an
      `ingestion_time()` offset for DD-001, DD-002 and the Tripwire look-backs
      ([threat model E10](threat-model.md#1-evasion-attacking-the-detections)).

### ⏳ LIVE-PENDING (needs an Azure workspace or an Anthropic key)

- [ ] `daredevil deploy sentinel --what-if -g <rg> -w <ws>` and a real deployment; Sentinel accepts the ATT&CK v16 translation of the v20.1 IDs (ADR 0010).
- [ ] Live parity tests: `DAREDEVIL_LIVE=1 uv run pytest -m live`.
- [ ] Upload the `DaredevilDriverIntel` watchlist and confirm Defender's `externaldata` reaches the LOLDrivers CSV.
- [ ] Verdict with a real Anthropic key. The tool loop, structured output, budget and fallbacks are tested with a scripted fake client only, and the model's case files have not been reviewed yet. `run_kql` has not been run against a live workspace.

## Decisions

Twelve architecture decision records, in [`docs/decisions/`](decisions/README.md):

| ADR | Decision |
|---|---|
| 0001 | Assume Microsoft Defender for Endpoint P2 (trial), with Event Log / Sysmon fallbacks |
| 0002 | Two Windows 11 Pro Hyper-V VMs; Server 2022 DC optional |
| 0003 | Emulate fake AV registration with replayed telemetry, not a PoC |
| 0004 | Keep the name Daredevil |
| 0005 | Radar API serves offline fixture data by default |
| 0006 | Apache-2.0 |
| 0007 | Verdict model is configurable; offline by default |
| 0008 | Heartbeat: weekday/weekend slots, sparse-slot floor, guard band, live-host check |
| 0009 | Kingpin guard: two layers, either marker, no bypass, audited refusals |
| 0010 | Current ATT&CK (v20.1) IDs; translated to v16 for Sentinel |
| 0011 | Host identity: time-bound IP claims with confidence; Echolocation uses ≥ 0.8 |
| 0012 | Verdict: manual read-only tool loop, structured output, rule-based offline case file |

## Safety on the build machine

- Nothing under `lab/` was executed on the laptop. PowerShell was checked statically
  (PSScriptAnalyzer) and with Pester tests that mock every system-changing cmdlet.
- `daredevil kingpin run` and `kingpin all` were never run against a real host. The runner
  is tested with a fake executor, a fake poller and fake clocks.
- No driver was compiled, signed or loaded. KP-KILL-DRIVER ships source and instructions,
  and its blocklist entry is a fake hash. Scent uses LOLDrivers metadata (hashes and names)
  only.
- No offensive binary was downloaded or written.

## Antivirus

No file was quarantined or blocked during the build. One finding is recorded in
[`dev-notes.md`](dev-notes.md): Defender real-time protection showed as *off* on the laptop.
That is pre-existing state, because a third-party antivirus is registered and Defender is
passive. It was not a side effect of the mocked tests.

## Release-readiness review

Before tagging v1.0.0, a reviewer who hadn't seen the build read the threat model, the demo
script and the README as a skeptical detection-engineering hiring manager. They reported
28 findings: 12 on the threat model, 8 on the demo script and 8 on the README. There was one
blocker too: `main` didn't have the Phase 4 work yet, so a fresh clone of the default branch
couldn't run the demo, and merging this PR resolves it. Each finding was fixed on the Phase 4
branch, in one commit per fix or per document area:

- **Code:** Verdict treats telemetry as untrusted (prompt framing, fields cut to 500
  characters, read-only check on suggested queries); the Radar API rejects foreign Host
  headers (DNS rebinding); DD-008's Defender rule watches the Azure Monitor Agent; CI holds
  `kingpin/guard.py` at 100% coverage.
- **Threat model:** new rows for ingestion delay (E10) and identity-sense spoofing (E11), an
  API-key section, and honest residuals for AMA and DCR tampering, slow baseline poisoning,
  the Kingpin guard's limits, evidence integrity and Verdict's free-text fields.
- **Demo script and README:** PowerShell 5.1-compatible commands (checked with its parser),
  a beat-by-beat tab plan with a 30-second terminal fallback, the three interview questions,
  and LIVE-PENDING and LAB-PENDING labels where the text read as proven.

The `docs/demo.md` steps were then run from a fresh clone in PowerShell, offline:
- setup took 22 s;
- `daredevil demo` exited 0;
- the fallback took 14 s;
- all four beats showed the narrated state in a headless browser.

## Notes from the build

- TypeScript is pinned to 6.0 in `web/` because `typescript-eslint` 8.74 supports TypeScript
  below 6.1.
- `astral-sh/setup-uv` has no floating major tag, so CI pins an exact release.
- Windows consoles default to cp1252; the CLI reconfigures stdout and stderr to UTF-8 so
  that the SIMULATED label and box drawing print.
