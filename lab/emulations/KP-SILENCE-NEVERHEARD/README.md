# KP-SILENCE-NEVERHEARD: inventory host never onboarded to the EDR (count replay)

Proves **DD-030**. The honest lab proof is a VM joined to the lab domain and never onboarded to
Defender; until the lab is built this technique is a **count replay**: `replay.jsonl` holds the
DNS and identity volumes of such a host over a week, generated from the `never_heard` scenario
by `tests/fixtures/gen.py` so the replay and the offline proof can't drift apart. The host is
also listed in the scenario's `inventory.csv`.

Offline, the simulated scorecard runs the `never_heard` scenario. Live (LAB-PENDING): add the
replayed host to the `DaredevilInventory` watchlist and ingest the rows through a Logs
Ingestion API DCR into a replay table (VERIFY-IN-LAB), with `DaredevilReplay = true` on every
row.

Nothing on any host changes; there is nothing to revert.
