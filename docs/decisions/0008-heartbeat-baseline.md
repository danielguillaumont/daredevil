# 0008: Heartbeat baseline refinements

- Status: accepted
- Date: 2026-12-01

## Context

BUILD_PLAN §6.1 specifies a rolling 7-day p50/p10 baseline for the same hour-of-week, a gap
threshold of `max(p10 × 0.25, 1)` and two consecutive windows. Building it against realistic
synthetic data (laptops that sleep, desktops that don't, weekend dips) exposed four problems.

## Decisions

1. **Slot = weekday/weekend × hour of day.** A 7-day window holds at most one sample per
   hour-of-week (four 15-minute windows), too few for a stable p10. Collapsing to
   weekday/weekend keeps the seasonality that matters and gives ~16 weekday samples per slot.
   Below `min_seasonal_samples` (8) the baseline falls back to all hours.
2. **Sparse slots are not eligible** (`min_baseline_p10`, default 4). With `p10 = 0` the
   formula's floor of 1 would flag every normally silent window, so a laptop that is usually
   asleep at 07:45 would alert every morning.
3. **Guard band** (`baseline_guard_hours`, default 24). Without it, the zero windows of an
   ongoing outage enter the same-slot baseline, pull p10 down and split one long gap into
   hourly fragments. The baseline now ignores the most recent day.
4. **DD-002 needs a live host** (`min_other_active`, default 1). A per-source gap is reported
   only if another host-local sense kept reporting. When everything goes quiet at once, the
   host is asleep or offline, which is the situation the project exists to tell apart from
   blinding.

## Consequences

- All four knobs are in `daredevil.example.yaml`, and the Sentinel KQL uses the same values.
- Brand-new hosts stay ineligible for 48 h, and new behaviour (a new night shift) takes up to
  a week to become "normal".
