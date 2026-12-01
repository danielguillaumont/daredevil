# DD-008 Security service stopped or disabled

| | |
|---|---|
| Module | Tripwire (touch) |
| Family | kill |
| Severity | high (medium for a crash alone) |
| ATT&CK | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) |
| Data | `Event`: System (Service Control Manager 7036/7040/7034, User32 1074, EventLog 6006) and Sysmon 4, via AMA; `DeviceProcessEvents` (MDE) |
| Sigma | [`sigma.yml`](sigma.yml) (`system`) |
| Kingpin | `KP-KILL-SVC` (offline proof: `svc_stop`; also fires in `byovd`) |

## What it detects

State changes of the services listed in
[`security_products.yaml`](../../src/daredevil/data/security_products.yaml) (Defender
Antivirus, Defender for Endpoint, Sysmon, and the Event Log and Security Center services):

| Signal | Source | Confidence |
|---|---|---|
| 7040 start type changed **to disabled** | System | 0.90 |
| 7036 service entered the **stopped** state | System | 0.85 |
| Sysmon 4 state **Stopped** | Sysmon | 0.85 |
| 7034 service terminated unexpectedly | System | 0.70 (medium) |
| More than one kind in a burst (e.g. disabled + stopped) | | +0.05 |

The Defender XDR variant ([`defender.kql`](defender.kql)) catches the command instead:
`sc stop|config … start= disabled`, `net stop`, `Stop-Service`, `Set-Service … Disabled`,
`sysmon -u`.

**The Azure Monitor Agent is a special case.** The System events above reach Sentinel
*through* AMA, so stopping AMA silences the evidence of its own stop (the Sentinel rule only
sees it if AMA ships the 7036 before it exits). The Defender variant also watches
`azuremonitoragent`, because MDE still reports while AMA is down. The other net is DD-002: the
event log and Sysmon go quiet while the EDR keeps reporting. A change to the data collection
rule happens in Azure, not on the host, and shows only in the Azure Activity log.

## Why it matters

Stopping the service is the bluntest blinding technique, and the classic one in ransomware
playbooks. Defender's own services are protected by Tamper Protection and PPL, so attackers kill
them through a vulnerable driver (DD-007); in this lab that shows up as a 7034 crash right after
the driver load (`byovd` fixture). Sysmon and the Event Log service have no such protection.

## False positives

| Case | Why it stays quiet | Scenario |
|---|---|---|
| Routine service churn; BITS start type changed | not security services | `baseline` |
| Sysmon upgraded in place | running again within 5 min (`tripwire.restart_grace_minutes`) | `service_restart` |
| Host shutting down | stops within 5 min of User32 1074 / EventLog 6006 (`shutdown_grace_minutes`) | `host_shutdown` |

7040 "disabled" is never suppressed.

## Triage

1. Which account and process? Sysmon 1 / 4688 / `DeviceProcessEvents` for `sc.exe`,
   `net.exe`, PowerShell around the time; 7040 also names the account in the event's
   security context.
2. Is the service back? If not, the host is blind on that sense: check DD-002 for the gap.
3. A 7034 crash of `Sense` or `WinDefend` right after an unknown driver load means BYOVD: see DD-007.
4. Restore the service (`Set-Service -StartupType Automatic; Start-Service`) and look at what
   ran while it was down.

## To verify

- `// VERIFY-IN-LAB`: the service and display names of Defender components and the Azure
  Monitor Agent (not listed on Learn's Defender pages), and that `param1`…`param4` are named
  `Data` elements in `EventData`.
- Sysmon 4's `State` element and values (`Stopped` / `Started`).
- Whether SCM logs 7036 for security services during shutdown at all (if not, the shutdown
  suppression is harmless).
