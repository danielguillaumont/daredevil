# 0005: Radar API serves offline fixture data by default

- Status: accepted
- Date: 2026-12-01

## Decision

The FastAPI service behind the Radar view reads from the configured `TelemetrySource`. With no
workspace configured it uses the offline fixture source, so the web UI runs without Azure. When
`DAREDEVIL_WORKSPACE_ID` (or `live.workspace_id` in `daredevil.yaml`) is set, it uses
`LogAnalyticsSource`.

## Consequences

- `daredevil demo` and `daredevil serve` work on a fresh clone.
- The UI shows which source is active, so simulated data is never mistaken for live data.
