# CLAUDE.md — Daredevil

## What this project is

Daredevil detects attacks that blind EDR (kill, silence, deceive, erase) by treating **silence as a signal** and cross-checking independent telemetry "senses" (EDR, Windows event logs, Sysmon, network, DNS, identity). Every detection is proven by a safe, reversible lab emulation (Kingpin). Target stack: Microsoft Defender for Endpoint / Defender XDR + Microsoft Sentinel, with Sigma for portability.

`BUILD_PLAN.md` is the source of truth for scope, order, detection specs and gates. Read it fully before starting, and re-read the relevant section before each phase.

This is a portfolio flagship for red / purple team, detection engineering and Microsoft security roles. Quality, clarity and a working demo matter more than feature count.

## How to work

- **Work autonomously.** Go through `BUILD_PLAN.md` phases in order, task by task, without stopping to ask for confirmation. Only stop for: a missing credential or lab resource you can't create, a decision listed under "Open decisions", or a safety rule below that would be violated.
- **One task = one commit.** Tick the matching checkbox in `BUILD_PLAN.md` in the same commit.
- **Respect the gates.** Don't start a phase until the previous gate passes. If a gate needs the live lab and it's unavailable, finish everything offline, note what's pending under the phase in `BUILD_PLAN.md`, and continue with offline-capable tasks of the next phase.
- **Offline first.** Everything must build, test and demo without Azure using `tests/fixtures/`. Live code paths sit behind `LogAnalyticsSource` and are tested only when `DAREDEVIL_LIVE=1`.
- **Never invent telemetry facts.** If you're not sure of a table name, column or event ID, mark it `# VERIFY-IN-LAB` in the KQL and list it in the detection's README under "To verify".
- Keep a short `CHANGELOG.md` (Keep a Changelog format) and update it per release tag.

## Git and attribution rules (strict)

- **Do not add Claude as an author, co-author or contributor anywhere.** No `Co-Authored-By: Claude` trailers, no "Generated with Claude Code" lines, no AI attribution in commit messages, PR descriptions, release notes, README or code comments.
- Commit messages: Conventional Commits (`feat(tripwire): add DD-003 WFP filter detection`, `test:`, `docs:`, `fix:`, `chore:`).
- Work on `main` for scaffolding. From Phase 1 on, use a branch per phase (`phase-1-heartbeat`) and merge when the gate passes. Tag releases `vX.Y.Z`.
- Never commit secrets, tenant IDs, workspace IDs, lab credentials or real hostnames from a non-lab environment. Use `.env` (gitignored) and `daredevil.example.yaml`.

## Safety rules (non-negotiable)

1. **Kingpin runs only against lab hosts.** `kingpin/guard.py` must check that the host is in `kingpin.allowed_hosts` **and** has the `daredevil-lab` marker. There is no `--force` or bypass flag. Build the guard and its tests before any emulation code.
2. **Every emulation is reversible** and has a `revert.ps1`. The runner refuses techniques without one.
3. **Never include, download or load a real vulnerable driver.** BYOVD is emulated with a benign, self-built, test-signed driver whose hash is added to a *test copy* of the blocklist.
4. Don't write EDR-killing or WFP-API silencing tools. Emulations use built-in Windows cmdlets/tools (Set-MpPreference, firewall cmdlets, wevtutil, auditpol, sysmon, service control) or vetted Atomic Red Team tests.
5. Verdict's AI tools are **read-only** queries. No response or containment actions run automatically; Verdict only recommends.
6. Every Kingpin run is written to `kingpin/audit.jsonl`.

## Commands

```bash
uv sync                                   # install
uv run pre-commit install
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run pytest                             # offline suite
DAREDEVIL_LIVE=1 uv run pytest -m live    # live parity tests (needs Azure creds)
uv run daredevil hunt --offline tests/fixtures/baseline
uv run daredevil demo
uv run daredevil kingpin all --host WIN11-LAB-02   # lab only
cd web && npm ci && npm run dev           # Radar view (Phase 4)
```

If a command above doesn't exist yet, creating it is part of the current task.

## Code conventions

- Python 3.12, type hints everywhere, `mypy --strict` on `src/`. Pydantic v2 models for all data crossing module boundaries.
- Small modules; pure functions for detection logic (input readings → findings) so they're easy to test.
- Config through `config.py` only; no hard-coded thresholds in engines (defaults live in `daredevil.example.yaml`).
- Logging with `structlog`; Rich for CLI output.
- PowerShell: PS 7, `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`, comment-based help, `-WhatIf` support where sensible.
- Frontend: TypeScript strict, React function components, D3 for the radar, dark theme with a red accent.

## Detection authoring checklist

Each `detections/DD-XXX-*/` folder needs:
- [ ] `detection.yaml` valid against the schema
- [ ] `sentinel.kql` (+ `defender.kql` if it applies), with comments and `// VERIFY-IN-LAB` markers where unsure
- [ ] `sigma.yml` if the logic fits Sigma (event-match rules do; Heartbeat/Echolocation usually don't. Say so in the README)
- [ ] `reference.py` implementing the same logic over `SenseReading` / raw events
- [ ] Scenario tests: at least one true positive + every listed false positive
- [ ] `kingpin.yaml` mapping to an emulation and expected alert
- [ ] `README.md`: what it detects, why it matters (cite the source research), ATT&CK, data sources, false positives, triage steps, "To verify" list

## Definition of done for any task

Lint, type-check and tests pass; docs updated; checkbox ticked in `BUILD_PLAN.md`; committed without AI attribution.
