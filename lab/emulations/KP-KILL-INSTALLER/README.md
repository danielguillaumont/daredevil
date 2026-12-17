# KP-KILL-INSTALLER: security agent upgrade interrupted (replay)

| | |
|---|---|
| Kind | **replay** ([ADR 0003](../../../docs/decisions/0003-wsc-replay.md)) |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/), [T1489](https://attack.mitre.org/techniques/T1489/) |
| Proves | DD-018 |
| Host changes | none |

## Why a replay

Interrupting a real agent upgrade can leave the lab host without a working agent and needs
the vendor's installer package. Kingpin replays the telemetry instead.

## What gets replayed

[`replay.jsonl`](replay.jsonl) is generated from the `byoi` scenario:

| Offset | Event |
|---|---|
| 0 s | Sysmon 1: `msiexec.exe /i C:\Users\Public\md4ws.msi /qn` |
| 84 s | System 7036: the Sense service entered the stopped state |
| 86 s | Sysmon 1: `taskkill /F /IM msiexec.exe` |

## Evidence labelling

The scorecard marks it `replay`, never `lab`.

## Revert

Nothing to revert: no host is touched.
