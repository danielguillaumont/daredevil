# 0015: New blindings, and when to replay instead of emulate (v3)

- Status: accepted
- Date: 2026-12-17

## Context

v1 covered the blinding moves of 2023–24: BYOVD, WFP filters, stopped services, cleared logs.
The [v1 review](../critique-v1.md) listed what changed in 2025–26: attackers stopped needing
a vulnerable driver. EDR-Freeze suspends the agent with a signed Windows crash dumper; bind
links redirect its folders; "bring your own installer" lets the vendor's own installer stop
it; a second, attacker-owned EDR blocks the real one; Defender's own boot-time removal driver
deletes what an admin lists for it; safe mode boots without it; and frozen updates leave it
"healthy" and stale. None of these trips a v1 rule until the agent has already gone quiet.

## Decisions

1. **Nine Tripwire detections, DD-016 to DD-024**, one per technique, each with a
   true-positive scenario and every listed false positive as fixtures.
2. **One normalised process-start and image-load shape** (`senses/process.py`) across
   `DeviceProcessEvents`, Sysmon 1/7 and Security 4688. Rules match on it, so a host with only
   Sysmon or only Windows auditing is covered by the same logic, and the KQL mirrors it with a
   shared `procs()` function.
3. **Replays for anything that would break or hollow out the lab agent.** CLAUDE.md rule 4
   forbids building EDR-killing tools. EDR-Freeze, bind links, interrupted installs, a rogue
   EDR, a staged boot-time removal list and wiped intelligence are all replays
   (`kind: replay`): the fixture's rows, re-based and labelled `DaredevilReplay = true`.
   Exclusions, exclusion reads and `bcdedit safeboot` (without a reboot) are small,
   reversible changes with built-in tooling, so they are real script emulations.
4. **Approved products and exclusions are config** (`blinding.approved_products`,
   `blinding.exclusion_allowed`), never inferred from telemetry, for the same reason as
   ADR 0014: anything the attacker can write must not decide what Daredevil trusts.
5. **Grade instead of drop.** A narrow exclusion is medium, a broad one high; repeated update
   failures are medium on their own; installs without a `taskkill` are 0.8, with one 0.9.

## Consequences

- 24 detections; the simulated scorecard covers all of them, the lab scorecard none yet.
- Every fixture for the six replays models a published write-up, not a capture, and says so
  in the detection README's "To verify". v4 (real-world proof) is where recorded data replaces
  them where public recordings exist.
- Sigma covers the event-match parts. DD-018 has no Sigma rule (a sequence plus an absence).
