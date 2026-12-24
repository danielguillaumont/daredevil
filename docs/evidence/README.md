# Kingpin lab evidence

This folder holds **only** evidence written by real Kingpin runs on the Daredevil lab VMs
(`uv run daredevil kingpin run|all --host <lab host>`): one `EvidenceRecord` JSON per run and
detection, named `<run_id>-<DD-XXX>.json`. The lab scorecard ([../scorecard.md](../scorecard.md))
is built from these files and nothing else.

Nothing here is hand-written or generated from fixtures. Fixture replays go to the separately
labelled [../scorecard-simulated.md](../scorecard-simulated.md) and are never saved here.

Each record says which technique ran on which host, when, whether the expected Sentinel alert
arrived (and its `SystemAlertId`), the time to detect, whether `revert.ps1` succeeded, and who
ran it. The full step-by-step trail stays in the operator's local `kingpin/audit.jsonl`.

Status: 5 of 31 detections verified (DD-006, DD-009, DD-010, DD-020 and DD-021), all on
`SRV22-LAB-01`, a Windows Server 2022 VM in the [Azure lab](../../lab/azure/README.md). The rest are
LAB-PENDING.
