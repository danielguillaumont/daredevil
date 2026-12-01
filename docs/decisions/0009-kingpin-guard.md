# 0009: Kingpin guard design

- Status: accepted
- Date: 2026-12-01

## Context

BUILD_PLAN §7.1 requires a guard that refuses to emulate unless the target is allow-listed
**and** carries the lab marker (MDE device tag or registry `HKLM\SOFTWARE\Daredevil\Lab = 1`),
refuses techniques without `revert.ps1`, has no bypass, and audits every run.

## Decisions

1. **Two independent layers.** `daredevil.kingpin.guard` checks before connecting, and every lab
   script calls `Assert-LabHost` again on the VM (lab name pattern plus registry marker). If one
   layer has a bug, the other still refuses.
2. **Either marker is enough, and both lookups are read-only.** The registry value is read over
   WinRM. The device tag comes from `DeviceInfo` in a **live** workspace only: a fixture
   (simulated) source can't vouch for a real host, and the probe rejects one at construction.
   If a probe raises, the marker counts as *not proven*.
3. **Extra refusals beyond the plan.** Loopback names and the machine Kingpin runs on are always
   refused, even if they are allow-listed, so a dev laptop can't be targeted by accident. Host
   names must match a strict pattern before they reach a probe, and the target travels to
   PowerShell in an environment variable, never interpolated into a command.
4. **Order of checks.** The technique is checked before the host, so a bad technique never
   triggers a remote probe. The allow-list is checked before any probe, so unlisted hosts are
   never contacted.
5. **Reversibility check.** `revert.ps1` must contain code, not just comments. Replay
   techniques (ADR 0003) change nothing on a host, so they need `replay.jsonl` instead of
   scripts.
6. **Audit trail.** Refusals and authorizations are appended to `kingpin/audit.jsonl` with the
   operator (`DAREDEVIL_OPERATOR`, else the OS user) and a UTC timestamp. The file is
   gitignored because it holds usernames. Run evidence is published separately as
   `EvidenceRecord`s.
7. **No bypass, enforced by tests.** No guard function takes a force/skip/override parameter,
   and `daredevil kingpin check --force` is a usage error.

## Consequences

Running Kingpin needs WinRM to the VM or a live Sentinel workspace with the device tag. On a
machine with neither, everything is refused, which is the intended failure mode.
