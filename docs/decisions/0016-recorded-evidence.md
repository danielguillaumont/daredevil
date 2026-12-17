# 0016: Recorded evidence, a third tier from other people's data (v4)

- Status: accepted
- Date: 2026-12-17

## Context

Until v3 every proof was ours: fixtures we generated (SIMULATED) or lab runs (none yet). The
[v1 review](../critique-v1.md) called this out: rules proven only on their author's own
fixtures prove the author agrees with themself. Public recordings of real attacks exist and
are free: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT) and
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) both
record logging and EDR tampering on real Windows hosts.

## Decisions

1. **Importers, not copies.** `daredevil import otrf|evtx` turns OTRF JSON (plain, `.zip`,
   `.tar.gz`) and EVTX files into `TelemetryEvent`s with the same table mapping the AMA
   connector uses (Security → `SecurityEvent`, the rest → `Event`). It hunts the recording
   directly or writes an offline fixture (`--out`). EVTX needs the optional `evtx` extra.
2. **Pinned by URL and SHA-256, never stored.** `recorded/catalog.yaml` lists each recording
   at a fixed commit on `raw.githubusercontent.com` with its SHA-256 and licence; branch URLs
   and other hosts are refused, and a download that does not match its hash is refused.
   Recordings are cached under `~/.cache/daredevil/recorded`, not committed, so the repo does
   not redistribute GPL data.
3. **A third evidence tier: RECORDED.** `daredevil recorded run` hunts every recording with
   every detection and writes `docs/scorecard-recorded.{md,json}` and its own badge. It is
   never merged with SIMULATED or lab. Per recording it records what was expected and fired,
   what was missed, and what else fired ("also fired"), which on someone else's data is
   either a real second signal or a false positive to read.
4. **Readings stay empty.** A recording is minutes long, so Heartbeat and Echolocation get no
   per-window readings and stay quiet. Only event-matching rules (Tripwire, Scent) can be
   proven this way; the scorecard says so by omission rather than by faking a baseline.
5. **Two checks in CI.** `recorded check` (offline) keeps the committed scorecard in step
   with the catalog; a separate job downloads the recordings and runs `recorded run --check`.

## What the recordings found

Running v3 over the OTRF defense-evasion set showed a real gap: logging switched off by
**registry writes** (the EventLog service's `Start` value set to 4 with `reg.exe` or a
payload, the `MiniNt` key, command lines removed from 4688, a log's `File` redirected).
These never reach System 7040, so DD-008 stays quiet. **DD-025** was written for them, and
its unit tests now pin the `wevtutil sl` short form the first draft missed.

## Consequences

- Gate met: 5 detections (DD-007, DD-008, DD-009, DD-010, DD-025) fire on 11 public
  recordings made by someone else.
- Recordings that show an action the telemetry cannot see (the EventLog threads stopped in
  memory) were probed and left out of the catalog: Daredevil cannot prove what is not logged,
  and Heartbeat would need hours of baseline the recording doesn't have.
- The catalog is the place to add more: a new entry with an expectation fails CI until the
  scorecard is regenerated.
