# KP-DECEIVE-UNHEARD: sensor healthy but its events silent (count replay)

Proves **DD-029**. Filtering a real sensor's events while leaving its health beacon alone is
sensor tampering, which Daredevil does not do (CLAUDE.md safety rule 4). This technique is a
**count replay**: `replay.jsonl` holds per-window volumes for the afternoon and evening with
the EDR count at zero, generated from the `healthy_unheard` scenario by `tests/fixtures/gen.py`
so the replay and the offline proof can't drift apart. The sensor's own `DeviceInfo` reports
are not replayed: on a lab host they come from the real, healthy sensor.

Offline, the simulated scorecard runs the `healthy_unheard` scenario. Live (LAB-PENDING): ingest
the rows through a Logs Ingestion API DCR into a replay table that the DD-029 rule unions with
the EDR counts (VERIFY-IN-LAB), with `DaredevilReplay = true` on every row.

Nothing on the host changes; there is nothing to revert.
