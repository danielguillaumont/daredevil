# KP-ERASE-ETW: disable one event channel

| | |
|---|---|
| Emulates | An attacker turns off a single event channel so their activity stops being recorded while the rest of the log looks healthy |
| ATT&CK | [T1685.001](https://attack.mitre.org/techniques/T1685/001/) |
| Proves | DD-012 |
| Kind | script: `emulate.ps1` / `revert.ps1` on the lab VM |

Uses only the built-in `wevtutil.exe`:

- `emulate.ps1` reads the channel (`wevtutil gl`), refuses if it is already off, then runs
  `wevtutil sl Microsoft-Windows-PowerShell/Operational /e:false`.
- `revert.ps1` runs `wevtutil sl <channel> /e:true` and verifies `wevtutil gl` says
  `enabled: true`.

Nothing patches ETW in memory: the channel switch is the safe, reversible stand-in for that
whole class (provider patching, session tampering), because Daredevil sees all of them the same
way, as one channel going quiet while the others carry on.

## Run

```bash
uv run daredevil kingpin run KP-ERASE-ETW --host WIN11-LAB-02
```

Then generate PowerShell activity on the VM (the lab's scheduled activity does this) so the
silence is meaningful. Expected alert: DD-012 after two complete 15-minute windows plus the
rule's 15-minute schedule, so allow up to an hour (`timeout_s: 3600` in DD-012's kingpin.yaml).

Or by hand on the VM: `.\emulate.ps1 -WhatIf`, `.\emulate.ps1`, wait, `.\revert.ps1`.

## To verify in the lab

- Whether `wevtutil sl /e:false` on Windows 11 writes any event of its own (System or the
  channel itself). If it does, add a Tripwire rule for the change itself.
- How fast AMA notices: rows for the channel should stop within one collection interval.
