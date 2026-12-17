# 0019: Canaries and contradictions: catch an EDR that lies (v7)

- Status: accepted
- Date: 2026-12-17

## Context

Every detection up to v6 asks whether a sense went *quiet*. The [v1 review](../critique-v1.md)
named the attacks that never make a sense quiet:

1. **Selective blinding.** A folder exclusion, an EDR-Redir style bind link or a trimmed sensor
   configuration leaves the EDR sending plenty, just not what the attacker does. Volume rules
   see nothing; the absence of one event among thousands is not a gap.
2. **A containment that does not hold.** Isolation is reported by the sensor that was just
   isolated. If its network filters are gone, the portal still says *Succeeded*.
3. **A sensor that reports health but nothing else.** The portal's device health is the
   sensor's report about itself; the SOC hunts on a different stream.

All three are contradictions between two things that should agree. None can be seen by
counting one stream.

## Decisions

1. **Make something happen on purpose.** A canary scheduled task (`deploy/canary`, plain
   PowerShell, GPO or Intune deployable, no Daredevil agent) starts `cmd.exe /c rem
   DDCANARY-<slot>` every 15 minutes. The token is the UTC slot, so every sense reports the
   same identity for the same beat. **DD-027** fires on `canary_min_missed` (2) beats in a row
   that Sysmon or 4688 saw and `DeviceProcessEvents` did not, after a 30-minute tolerance for
   late rows. A beat no sense saw is ignored: a powered-off host is not blind.
2. **Read isolation from the API, read-only.** Isolation is a machine action that no advanced
   hunting or Log Analytics table carries, so `sources/mdeapi.py` lists
   `Isolate`/`Unisolate` actions with `Machine.Read.All` and shapes them as
   `MdeMachineActions` events. It never calls an action endpoint. Off by default. **DD-028**
   compares them with the corporate DNS server's log, a witness outside the host: three
   lookups for non-Defender names after a 5-minute grace, before the release, is a phantom
   isolation. Sentinel gets the isolation list from a `DaredevilIsolated` watchlist.
3. **Hold the health beacon against the stream.** **DD-029** reuses DD-002's gap test on the
   EDR sense and keeps a gap only when `DeviceInfo` reported a healthy `SensorHealthState`
   inside it. The healthy report proves the host is on, so no other-sense requirement is
   needed; a sensor that admits it is down stays DD-001's.
4. **Replays, not tampering.** Blinding a sensor, breaking an isolation and filtering a
   sensor's events are all sensor tampering, which Kingpin never does. KP-DECEIVE-CANARY and
   KP-DECEIVE-ISOLATION are event replays, KP-DECEIVE-UNHEARD a count replay; the real canary
   task is the lab's proof that the beats are seen when nothing is wrong.

## Consequences

- Gate: `canary_blind` raises DD-027 and no heartbeat rule; `canary_off` (host shut down)
  raises nothing (`tests/unit/test_contradictions_v7.py`). `phantom_isolation` and
  `healthy_unheard` raise DD-028 and DD-029; `real_isolation` and `canary_ok` raise nothing.
- The canary can be learned (threat model T11). It catches broad blinding, not a surgical
  exclusion of one binary.
- The Defender API identity is a new secret to protect (threat model T10); read permission
  only.
- LIVE-PENDING: whether MDE reports every canary beat, the machine action field names, the
  names an isolated host still resolves, and `DeviceInfo` cadence during an upload block.
