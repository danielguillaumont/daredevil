# KP-SILENCE-FADE: EDR telemetry walked down over two weeks (count replay)

Proves **DD-026**. A slow fade takes weeks, and fading a real sensor on purpose would leave the
lab host half-blind for that long, so this technique is a **count replay**: `replay.jsonl`
holds per-window EDR volumes for 14 days, each row an offset from the first window, ramping
from normal down to 15%. It is generated from the `slow_fade` scenario by
`tests/fixtures/gen.py`, so the replay and the offline proof can't drift apart.

Offline, the simulated scorecard runs the `slow_fade` scenario. Live (LAB-PENDING): ingest the
rows through a Logs Ingestion API DCR into a replay table that the DD-026 rule unions with the
EDR counts (VERIFY-IN-LAB), with `DaredevilReplay = true` on every row.

Nothing on the host changes; there is nothing to revert.
