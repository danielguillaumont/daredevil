# DD-001 Blinded host: EDR silent while other senses stay active

| | |
|---|---|
| Module | Echolocation (flagship) |
| Family | kill / silence |
| Severity | high; critical when a Tripwire or Scent finding hit the same host (Sentinel: High) |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) |
| Data | Device* tables and `DeviceInfo` (MDE P2), `SecurityEvent` / `Event` (AMA), ASIM `_Im_NetworkSession` and `_Im_Dns`, `SigninLogs`, `IdentityLogonEvents`, `DeviceNetworkInfo` + `Heartbeat` for host identity |
| Sigma | Not expressible: it compares counts across sources against baselines, which Sigma can't do |
| Kingpin | `KP-SILENCE-WFP` on WIN11-LAB-02 (offline proof: `blinded_wfp`, `byovd`, `dns_sinkhole`) |

## What it detects

The host's EDR stops reporting while independent senses that the attacker didn't touch
(the perimeter firewall, the corporate DNS server, Entra / Defender for Identity sign-ins and
the Windows event log) keep seeing the same host at normal levels.

## Why it matters

Killing, silencing or deceiving an EDR all end with the console no longer hearing from the
sensor. EDRSilencer blocks the sensor's traffic with WFP filters ([Trend Micro,
2024](https://www.trendmicro.com/en_ca/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html)),
BYOVD tools terminate the sensor process, and a hosts-file sinkhole cuts it off from its cloud.
The Defender portal then shows the device as merely inactive, which is also what a laptop in a
backpack looks like.

Echolocation resolves that ambiguity with a simple fact: **a sleeping or powered-off machine is
silent on every sense at once; a blinded one keeps talking.** It doesn't need to know *how* the
EDR was blinded, so it also catches techniques no Tripwire rule covers.

## Logic

For each host and 15-minute window:

```text
edr_silent   = EDR heartbeat gap (DD-002's baseline logic) OR SensorHealthState != Active
active_other = senses in {network, dns, identity, eventlog} with count >= max(1, p10)
               and a host mapping we trust (confidence >= 0.8, ADR 0011)
blinded      = edr_silent AND active_other >= 2
confidence   = 0.5 + 0.15 * (active_other - 1) + 0.1 * (related Tripwire/Scent hit), cap 0.99
```

1. Consecutive EDR-silent windows form an episode. An episode with at least 2 consecutive
   blinded windows becomes one finding, starting at the first of them. A long outage stays
   one finding even when the other senses dip at night.
2. Severity is high, or critical when a Tripwire or Scent finding (DD-003 to DD-013 except the
   Heartbeat ones) hit the host from 60 minutes before the episode until its end. The finding
   lists those findings as evidence.
3. **Host identity.** DNS and firewall rows only carry an IP. An IP counts for a host only if
   that host claimed it (MDE `DeviceNetworkInfo`, AMA `Heartbeat`) within 30 minutes and no
   other host claimed it within 2 hours. That stops a VPN or DHCP address reused by another
   device from making a sleeping laptop look alive ([ADR 0011](../../docs/decisions/0011-host-identity.md)).

Thresholds live in `daredevil.example.yaml` under `echolocation:`, `heartbeat:` and `hostmap:`.
The engine is [`src/daredevil/senses/echolocation.py`](../../src/daredevil/senses/echolocation.py);
[`reference.py`](reference.py) wires it to a telemetry source.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Normal week (nights, weekends, diurnal lows) | No EDR gap against the host's own baseline | `baseline` |
| Laptop asleep mid-afternoon | Every sense silent: no other sense is active | `laptop_sleep` |
| Reboot, sensor reconnects one window late | One low EDR window is not a gap | `reboot_lag` |
| Laptop asleep, its VPN address reused by another device | The IP's last claim is stale (0.65), then expired: DNS and firewall don't count for the laptop | `vpn_ip_reuse` |
| Two normal days: sleep, lunch lid-close, VPN drop, patch reboots | Sleep is silent everywhere; off-VPN the EDR keeps reporting | `normal_48h` |
| Only Sysmon stopped | The EDR keeps reporting (DD-008 / DD-011 fire instead) | `svc_stop` |

Known gaps: a host whose IP claims arrive less often than every 30 minutes loses its DNS and
firewall senses here, so it needs identity or event-log activity to be judged. That trades
recall for precision. A server with an always-on sensor outage *and* busy services will alert,
which is correct: its EDR is blind.

## Triage

1. Confirm the silence: MDE device page last-seen time and sensor health, and the EDR row
   count in the evidence.
2. Read the related findings. DD-003 (WFP filter), DD-008 (service stopped), DD-013 (hosts
   sinkhole) or DD-007 (vulnerable driver) usually explain *how*.
3. Check which senses stayed active and what they show: outbound connections in the firewall,
   DNS queries, interactive sign-ins. This is what the attacker is doing while blind.
4. Treat the host as compromised and blind. Contain it through controls the attacker can't
   reach from the host: switch port or NAC quarantine, firewall block, Conditional Access /
   disable the device in Entra, revoke sessions. "Isolate device" in MDE won't reach a
   sensor that can't talk to its cloud.

## Sentinel deployment notes

- Scheduled rule, every hour, 8-day look-back (Sentinel runs a rule that looks back 2 days or
  more at most hourly). The windows stay 15 minutes; each run re-checks the last two complete
  windows, so a silence that lasts is caught on the next run, up to an hour late, so incidents group by `Host` over 5 hours (generated Bicep) to keep one
  incident per outage.
- Sentinel has no critical severity. The rule is High, and related Daredevil Tripwire alerts
  join the same incident through host grouping and are listed in `RelatedAlerts`.
- The query is heavy. For more than a few hundred hosts, precompute 15-minute counts per host
  and sense with a summary rule.

## To verify

- `// VERIFY-IN-LAB`: `DeviceNetworkInfo` reporting cadence and `IPAddresses` element names;
  `Heartbeat.ComputerIP` may be a NAT address.
- `// VERIFY-IN-LAB`: `SensorHealthState` values other than `Active`, and how quickly the state
  changes after the sensor is cut off.
- `// VERIFY-IN-LAB`: ASIM `_Im_NetworkSession` / `_Im_Dns` deployed, and whether
  `SrcHostname` is populated by the lab firewall and DNS server.
- `// VERIFY-IN-LAB`: Sysmon `Source` value in `Event` (excluded from the event-log sense).
- `// VERIFY-IN-LAB`: `SecurityAlert.Entities` shape (`Type == "host"`, `HostName`) for
  Daredevil alerts.
- Live parity between this query and `reference.py` (`DAREDEVIL_LIVE=1 uv run pytest -m live`).
