# DD-026 Telemetry fading (slow poisoning)

| | |
|---|---|
| Family | silence, deceive |
| Module | Heartbeat (long horizon) |
| Severity | medium |
| ATT&CK | T1685 |
| Data | Daily counts per host and sense: MDE `Device*` tables, `SecurityEvent`, `Event` (incl. Sysmon) via AMA |
| Kingpin | KP-SILENCE-FADE (count replay) |

## What it detects

A sensor walked down over weeks rather than switched off. DD-002 compares every 15-minute
window with the same slot over the **previous week**. An attacker who narrows an EDR's view a
little each day (a filter widened, an event type dropped from a Sysmon config, a forwarder
throttled) drags that week down with them, so no two windows in a row are ever low against it.
DD-026 compares the **last week** with the **three weeks before**:

1. Daily totals per host and sense over `heartbeat.long_horizon_days` (28).
2. Median day of the last `fade_recent_days` (7) vs the median day of the 21 before.
3. Fires when EDR, event log or Sysmon fell under `fade_ratio` (50%), on a stream that had
   at least `fade_min_daily_events` (200) per day and 14 reference days.
4. Only if another sense on the host held `fade_other_ratio` (80%): a host whose user is
   away winds down on every sense at once (`quiet_fortnight`).

v6 also gave DD-001, DD-002 and DD-012 a **floor**: each window's p10 is never below the p10 of
the same slot in the 21-day reference period, so a slot that was eligible can't stop being
eligible as the recent week is poisoned. The floor catches a deep fade window by window;
DD-026 catches the halving that stays above the floor.

## Why it matters

Weeks-long, low-and-slow tampering is how an operator avoids exactly the step change that
heartbeat monitoring looks for. Microsoft's own [data connector health
guidance](https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health)
watches for drops against a recent baseline; the [v1 review](../../docs/critique-v1.md)
called out that a self-referencing baseline can be poisoned.

## False positives

- `long_quiet`: five ordinary weeks on a desktop and a domain controller.
- `quiet_fortnight`: every sense on the host winds down together (holiday, project ended).
- A deliberate change: a slimmer Sysmon config or a new EDR exclusion policy rolled out on
  purpose. That is a real, lasting drop in visibility, so it should be reviewed; once accepted
  it stops firing after three weeks as the reference catches up.

## Triage

1. Which sense faded, by how much, and since when? Plot its daily count for 28 days.
2. What changed on the host in that period: Sysmon config hash (DD-011), Defender exclusions
   (DD-020), WFP filters (DD-003), DCR edits (DD-015), agent versions?
3. Compare with peers in the same host group: a fleet-wide change is a policy, one host is a
   question.

## To verify

- Sysmon `Source` value in `Event` under AMA (shared with DD-002).
- `DnsEvents` vs `_Im_Dns` for the DNS sense in the workspace.
- Days with no rows at all are absent in KQL (counted as zero in Python); a sense that stops
  completely is DD-002's job.
