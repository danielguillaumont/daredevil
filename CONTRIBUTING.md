# Contributing to Daredevil

Thanks for your interest. Daredevil is a small, opinionated project: detection content for
attacks that blind the EDR, where every rule is tested offline and proven in a lab. Contributions
that keep that bar are very welcome, and the most useful ones are:

- **False-positive reports** from real environments (redacted), with the activity that caused them.
- **Detection proposals** for kill, silence, deceive or erase techniques, with public research.
- **Lab results**: if you run Kingpin in your own lab, the scorecard and any `VERIFY-IN-LAB`
  table, column or event ID you confirmed or corrected.
- Bug fixes in the CLI, the Radar app or the site.

Please open an issue before a large change, so we can agree on the approach first.

## Ground rules

- **Safety first.** Read [SECURITY.md](SECURITY.md#safety-posture). No offensive tooling, no
  exploits, no real vulnerable drivers, no bypass flag on the Kingpin guard. Emulations use
  built-in Windows tools and ship a `revert.ps1`.
- **Never invent telemetry facts.** If you are not sure of a table, column or event ID, mark it
  `// VERIFY-IN-LAB` in the KQL and list it in the detection README under "To verify".
- **Label simulations.** Anything produced from fixtures is shown as
  **SIMULATED — fixture replay, not lab evidence**, never as lab evidence.
- **No secrets.** No tenant, subscription or workspace IDs, credentials or real hostnames. Use
  `.env` (gitignored) and `daredevil.example.yaml`.

## Set up

You need [uv](https://docs.astral.sh/uv/), git and Node.js 20 or later.

```bash
uv sync
uv run pre-commit install
uv run daredevil demo            # the offline story
npm --prefix web ci              # Radar app and project site
```

## Checks

Everything runs offline; CI runs the same commands.

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy src                  # strict
uv run pytest                    # offline suite, coverage gate 85%, Kingpin guard 100%

cd web
npm run lint && npm run typecheck && npm run build
npx playwright test              # Radar demo story against `daredevil serve`

# Project site
uv run daredevil export site     # from the repo root
npm run build:site && npm run test:site
```

Live tests against Azure only run with `DAREDEVIL_LIVE=1 uv run pytest -m live` and real
credentials. CI never runs them.

## Adding a detection

Each detection is a folder `detections/DD-XXX-<slug>/` with:

- `detection.yaml`, valid against the schema;
- `sentinel.kql` (plus `defender.kql` if it applies), commented, with `VERIFY-IN-LAB` markers;
- `sigma.yml` if the logic fits Sigma (event-match rules do; baseline and cross-sense rules
  usually don't, and the README says so);
- `reference.py`, the same logic in Python over the fixture readings;
- scenario tests: at least one true positive and every listed false positive;
- `kingpin.yaml`, mapping to an emulation and the expected alert;
- `README.md`: what it detects, why it matters (cite the research), ATT&CK, data sources, false
  positives, triage steps and a "To verify" list.

Then regenerate the derived files: `uv run daredevil detections catalog` and
`uv run daredevil deploy sentinel --what-if` (it regenerates the analytics-rules Bicep).

## Code style

- Python 3.12, type hints everywhere, `mypy --strict` on `src/`, Pydantic v2 models across
  module boundaries, pure functions for detection logic, configuration through `config.py`
  only, `structlog` for logging.
- PowerShell 7 with `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`,
  comment-based help and `-WhatIf` where it makes sense.
- TypeScript strict, React function components, colours only from `web/src/tokens.css`
  ([brand guide](docs/brand/BRAND.md)).

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org/): `feat(tripwire): …`, `fix: …`,
  `docs: …`, `test: …`, `chore: …`. One logical change per commit.
- Add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
- Fill in the pull request checklist. CI must be green before review.

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), and you agree to follow the [code of conduct](CODE_OF_CONDUCT.md).
