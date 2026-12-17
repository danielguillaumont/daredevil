# KP-DECEIVE-BINDLINK: bind link API loaded by a tool (replay)

| | |
|---|---|
| Kind | **replay** ([ADR 0003](../../../docs/decisions/0003-wsc-replay.md)) |
| ATT&CK | [T1685](https://attack.mitre.org/techniques/T1685/), [T1574](https://attack.mitre.org/techniques/T1574/) |
| Proves | DD-017 |
| Host changes | none |

## Why a replay

A real bind link over a security product's folder breaks that product on the lab host, which
is exactly the kind of EDR-breaking tool Daredevil does not build (CLAUDE.md safety rule 4).
Kingpin replays the image-load telemetry instead.

## What gets replayed

[`replay.jsonl`](replay.jsonl) is generated from the `bindlink_redirect` scenario: one Sysmon 7
row, `C:\ProgramData\redir\redir.exe` loading `C:\Windows\System32\bindfltapi.dll`.

## Evidence labelling

The scorecard marks it `replay`, never `lab`.

## Revert

Nothing to revert: no host is touched.
