# Development notes

Observations from building Daredevil on a developer laptop (not a lab host). Nothing under
`lab/` is ever executed here. PowerShell is validated with PSScriptAnalyzer and Pester tests
that mock every system-changing cmdlet, from a non-elevated session.

## 2026-12-01: Defender state on the dev laptop

While adding the KP-DECEIVE-RTP Pester tests, a read-only `Get-MpComputerStatus` showed
real-time protection **off**. Investigation (read-only):

- `AMRunningMode = Not running` and `AntivirusEnabled = False`: a third-party antivirus is
  registered with Windows Security Center, so Defender Antivirus has stepped aside, as it does
  by design.
- The newest Defender 5001/5007/5013 events on the machine are from 2024. None were written
  by the test run.
- The tests ran non-elevated with `Set-MpPreference` mocked, and `%ProgramData%\Daredevil`
  (where emulate.ps1 would save state) does not exist.

So this is pre-existing machine state, not a side effect. It is also a reminder of why DD-005
keys on the *change* events (5001/5007) rather than on the protection *state*: on a machine
where Defender is passive behind another antivirus, "RTP off" is the normal baseline and must
not alert.

No file has been quarantined by antivirus during development so far.
