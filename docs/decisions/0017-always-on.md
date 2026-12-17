# 0017: Always on: incidents, not findings (v5)

- Status: accepted
- Date: 2026-12-17

## Context

Until v4 Daredevil answered when asked: `hunt` printed findings and exited. The
[v1 review](../critique-v1.md) called this the biggest practical gap: a blinding at 02:00 is
found when someone next runs a hunt. Running `hunt` from cron would not fix it either: the same
gap would alert every 15 minutes until somebody muted it, which is how alerts get ignored.

## Decisions

1. **Alert on incidents, not findings.** One incident per host episode: a finding joins the
   host's open incident within `correlation.case_window_minutes`. Alerts only on transitions:
   opened, escalated, resolved. The same hit seen on the next run is the same
   `finding_id` and never opens a second incident, even after the first is resolved.
2. **Duration is severity.** A blinding that lasts is worse than one that doesn't: each step
   in `watch.escalate_after_minutes` raises the incident one level. An ongoing gap keeps its
   incident alive because its end keeps moving; a finished hit seen again does not.
3. **SQLite, standard library.** Incidents, an outbox and run history in one file; models
   stored as JSON with a schema version. No server to run; `:memory:` for replays.
4. **At-least-once delivery, in order.** Alerts go to an outbox per sink and leave it only when
   sent. A failure pauses that sink until the next run; after `max_delivery_attempts` the alert
   is dropped and the run exits 3, so a dead channel shows up in the scheduler.
5. **Watch has a heartbeat of its own.** Silence is a signal for Daredevil too: whoever receives
   the alerts should alert on the heartbeat's absence (threat model T9).
6. **Webhook URLs only from the environment, https only.** A URL in a committed config file
   is a credential leak.
7. **Host groups are separate passes.** A group overrides detection-tuning sections only;
   each group runs every detection with its merged settings and keeps its own hosts'
   findings. Engines stay unaware of groups. Cost: one pass per group with hosts.
8. **Replay is a first-class command.** `watch replay` runs the loop on a simulated clock over
   a fixture, which is how the Phase 8 gate is tested and how a reader sees the alert stream
   without Azure.

## Consequences

- One week replayed (`tests/fixtures/watch_week`) gives exactly the alerts in
  [docs/watch.md](../watch.md).
- Each run re-hunts the look-back window (default 24 h, extended back to the start of open
  incidents, capped at 7 days). Cheap on fixtures; on a large live workspace the interval and
  look-back are the knobs.
