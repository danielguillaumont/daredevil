## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] `uv run ruff check . && uv run ruff format --check .`, `uv run mypy src` and `uv run pytest` pass
- [ ] Web changes: `npm run lint`, `npm run typecheck` and `npm run build` in `web/`
- [ ] Docs and `CHANGELOG.md` (Unreleased) updated
- [ ] No secrets, tenant/subscription/workspace IDs, real hostnames or production telemetry
- [ ] Anything simulated is labelled **SIMULATED — fixture replay, not lab evidence**

### New or changed detection

- [ ] `detection.yaml` valid against the schema; `sentinel.kql` (plus `defender.kql` and `sigma.yml` where they apply)
- [ ] `reference.py` with a true-positive test and a test for every listed false positive
- [ ] Unconfirmed tables, columns or event IDs marked `VERIFY-IN-LAB` and listed in the README
- [ ] `kingpin.yaml` maps to an emulation that uses built-in tools and has a `revert.ps1`
- [ ] `uv run daredevil detections catalog` re-run
