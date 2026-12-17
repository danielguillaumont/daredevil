# Public recordings

[`catalog.yaml`](catalog.yaml) pins public recordings of real attacks by URL (at a fixed
commit) and SHA-256. Nothing is stored here: `daredevil recorded fetch` downloads them into
`~/.cache/daredevil/recorded` and refuses any file whose hash does not match.

```bash
uv sync --extra evtx               # EVTX support (python-evtx)
uv run daredevil recorded list     # what is pinned, and what is cached
uv run daredevil recorded fetch    # download and verify
uv run daredevil recorded run      # hunt them all; writes docs/scorecard-recorded.*
uv run daredevil import otrf path/to/dataset.zip         # hunt one recording of your own
uv run daredevil import evtx path/to/log.evtx --out fx/  # or turn it into a fixture
```

Results: [docs/scorecard-recorded.md](../docs/scorecard-recorded.md). Why this tier exists:
[ADR 0016](../docs/decisions/0016-recorded-evidence.md).

## Sources and licences

| Source | Licence | Credit |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | Roberto and Jose Rodriguez (Open Threat Research Forge) |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | Samir Bousseaden |

The recordings stay with their authors under their licences; this repository links to them
and records their hashes only.

## Adding a recording

1. Import it locally: `daredevil import otrf FILE --json` and see what fires.
2. Add an entry with a commit-pinned `raw.githubusercontent.com` URL, its SHA-256, licence and
   `expect` (the detections that should fire). Say in `notes` why anything else fires.
3. `daredevil recorded run`, then commit the catalog and the regenerated scorecard.
