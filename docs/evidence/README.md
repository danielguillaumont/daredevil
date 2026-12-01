# Kingpin lab evidence

This folder holds **only** evidence written by real Kingpin runs on the Daredevil lab VMs
(`uv run daredevil kingpin run|all --host WIN11-LAB-0X`): one `EvidenceRecord` JSON per run and
detection, named `<run_id>-<DD-XXX>.json`. The lab scorecard ([../scorecard.md](../scorecard.md))
is built from these files and nothing else.

Nothing here is hand-written or generated from fixtures. Fixture replays go to the separately
labelled [../scorecard-simulated.md](../scorecard-simulated.md) and are never saved here.

Each record says which technique ran on which host, when, whether the expected Sentinel alert
arrived (and its `SystemAlertId`), the time to detect, whether `revert.ps1` succeeded, and who
ran it. The full step-by-step trail stays in the operator's local `kingpin/audit.jsonl`.

Status: no lab runs yet (the lab is LAB-PENDING, see [BUILD_PLAN.md](../../BUILD_PLAN.md)).
