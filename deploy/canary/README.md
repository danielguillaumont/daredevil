# Daredevil canary

A scheduled task that, every 15 minutes, starts `cmd.exe /c rem DDCANARY-<yyyyMMddHHmm>` as
SYSTEM. The process does nothing. Its only job is to be seen: Defender for Endpoint, Sysmon and
Windows auditing must all report every beat. When Sysmon or 4688 report beats the EDR does not,
[DD-027](../../detections/DD-027-canary-unseen-by-edr/README.md) fires: the EDR is up, reporting
other things, and blind to this host's process starts.

Heartbeat rules count events and cannot tell "nothing happened" from "the sensor stopped
seeing it". The canary makes something happen on purpose.

| File | What it does |
|---|---|
| [`Invoke-DaredevilCanary.ps1`](Invoke-DaredevilCanary.ps1) | one beat (what the task runs) |
| [`Install-DaredevilCanary.ps1`](Install-DaredevilCanary.ps1) | copies the script to `%ProgramData%\Daredevil\canary` and registers `\Daredevil\Daredevil Canary` |
| [`Uninstall-DaredevilCanary.ps1`](Uninstall-DaredevilCanary.ps1) | unregisters the task and removes the folder |

All three support `-WhatIf` and change nothing else on the host.

## Deploy

```powershell
.\Install-DaredevilCanary.ps1 -WhatIf      # see what it would do
.\Install-DaredevilCanary.ps1              # as an administrator
```

At scale, run `Install-DaredevilCanary.ps1` as a Group Policy or Intune startup script. Keep
`-Marker` and `-IntervalMinutes` in step with `contradictions.canary_marker` and
`contradictions.canary_interval_minutes` in `daredevil.yaml`.

The host needs a witness: Sysmon with process creation (event 1) collected through AMA, or
the "Audit Process Creation" policy with "Include command line in process creation events"
(4688). Without one, DD-027 has nothing to compare the EDR with.

## Threat model

An attacker who knows about the canary can exclude only their own tools and leave the canary
visible, or stop the task. The canary catches broad blinding (folder exclusions, bind-link
redirects of `System32`, a sensor configured to drop process events), not a surgical exclusion
of one binary; stopping the task stops the beats on every sense at once, which DD-027 ignores
by design, so pair it with the Tripwire rules on scheduled task changes. The marker is not a
secret, and the task changes nothing, so learning about it gains an attacker little else.

## To verify

- That Defender for Endpoint reports the canary's `cmd.exe` start on every beat (it may cap
  repetitive process events per device; VERIFY-IN-LAB).
- That the scheduled task's beats land in the right 15-minute slot when the host resumes
  from sleep (`-StartWhenAvailable` runs a missed beat late, with the late slot's token).
