# 0018: Stronger baselines: a month of memory, peers, and patience (v6)

- Status: accepted
- Date: 2026-12-17

## Context

The [v1 review](../critique-v1.md) found three ways to beat Heartbeat without ever tripping it:

1. **Slow poisoning.** The baseline is the same slot over the previous week. Fade a sensor a
   little every day and the week follows it down; no two windows are ever low against it.
2. **No baseline at all.** A new or reimaged host has under 48 hours of history, so it is
   never judged. A host that arrives already blinded stays invisible.
3. **Late data.** Log Analytics ingests with a delay. The newest window is often half in, so
   on a live workspace the last half hour can look like a gap.

And one identity weakness: live counts were keyed on the device *name*, which changes on a
rename and collides on a reimage.

## Decisions

1. **A reference period and a floor.** The 21 days before the baseline week
   (`heartbeat.long_horizon_days` 28 minus `baseline_days` 7) give each slot a reference
   p50/p10, computed once per hunt. A window's p10 is never below its slot's reference p10:
   a slot that was eligible stays eligible however the last week is poisoned. Cost: baselines
   read 28 days of counts instead of 7; the per-window baseline now slices its week with a
   binary search, so the extra history doesn't slow the hot loop.
2. **DD-026 Telemetry fading.** Daily totals per host and sense; the last week's median day
   against the median day of the three weeks before. Fires under 50% on EDR, event log or
   Sysmon while another sense on the host held 80%, so a host whose user is away (every sense
   down together) stays quiet. The floor catches a deep fade window by window; DD-026 catches
   the halving that stays above it.
3. **Peer baselines inside host groups.** A reading with no baseline of its own takes the
   median baseline of its host group's peers for that sense and window, with at least
   `min_peers` (2). Hosts in no named group never borrow: a laptop and a domain controller
   are not peers.
4. **Patience for late data.** Windows newer than `heartbeat.ingestion_lag_minutes` (15) are
   not judged. `daredevil lag` measures `ingestion_time() - TimeGenerated` per table and says
   whether the setting covers the worst p95.
5. **Device ID first.** Live per-window counts carry `DeviceKey` (MDE `DeviceId`, Entra
   `DeviceDetail.deviceId`) and resolve through it when the host map knows it; the name is
   the fallback.

## Consequences

- Gate: `slow_fade` (EDR walked down to 15% over two weeks) raises DD-026, and DD-002/DD-001
  once it drops under the floor; with `long_horizon_days: 0` the same data raises nothing.
  `late_ingest` raises nothing; with `ingestion_lag_minutes: 0` it raises DD-002.
- Gaps are reported up to 15 minutes later than before. That is the price of not paging on
  half-ingested data, and it is configurable.
- `live.timespan_hours` defaults to 30 days so the reference period is in range.
