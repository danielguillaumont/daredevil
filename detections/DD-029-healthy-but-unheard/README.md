# DD-029 Healthy but unheard

| | |
|---|---|
| Module | Echolocation (contradiction) |
| Family | deceive, silence |
| Severity | high |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | `DeviceInfo` (`SensorHealthState`); `DeviceEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceRegistryEvents`, `DeviceFileEvents` (MDE P2) |
| Sigma | none: a heartbeat gap compared with a health stream is not an event match |
| Kingpin | `KP-DECEIVE-UNHEARD`, a replay (offline proof: `healthy_unheard`) |

## What it detects

An EDR heartbeat gap, found exactly as DD-002 finds it (same-slot baseline, two low windows,
ingestion lag left out), during which `DeviceInfo` reported a healthy `SensorHealthState`
(`echolocation.healthy_sensor_states`) at least
`contradictions.unheard_min_health_reports` (1) times.

| Signal | Confidence |
|---|---|
| One healthy report inside the gap | 0.75 |
| each extra report | +0.05 (max 0.9) |

## Why it matters

Health dashboards, the Defender portal's device inventory and most "is the agent running"
checks read the sensor's report about itself. The SOC hunts on a different stream. An attacker
who filters the sensor's telemetry, freezes its event pipeline (EDR-Freeze, DD-016) or blocks
its event uploads while leaving the health beacon alone gets a host that looks fine
everywhere a human checks and tells the SOC nothing. DD-002 sees the gap but cannot tell it
from an outage; this rule adds the contradiction: the sensor says it is fine *while* it is
silent, so it is not off, not asleep and not unreachable.

A healthy report inside the gap also proves the host is powered on, so a sleeping laptop or a
shutdown never matches, and a sensor that admits it is unhealthy is DD-001's case, not this one.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| The host powers off mid-afternoon | no health reports during the silence | `canary_off` |
| The sensor is cut off from the cloud | it stops reporting health too (DD-001) | `blinded_wfp` |
| A normal week | no gap | `baseline` |

## Triage

1. Pull the host's `DeviceInfo` rows for the gap: is the health beacon arriving on its usual
   cadence while everything else stopped?
2. Look for what sits between the sensor and its event upload: WFP filters (DD-003), frozen
   sensor processes (DD-016), bind links or exclusions (DD-017, DD-020), sinkholed telemetry
   domains (DD-013). Missed canaries (DD-027) on the same host confirm the blindness.
3. Treat the host as unmonitored: contain it from outside (network), not through the sensor.

## To verify

- `// VERIFY-IN-LAB`: `DeviceInfo` cadence while the sensor is healthy, and whether a sensor
  whose event uploads are blocked keeps sending `DeviceInfo` (it may share the channel, in
  which case this rule only catches local filtering and freezes, not network blocks).
- `SensorHealthState` values the lab sensor reports (`Active`, `Inactive`, ...).
