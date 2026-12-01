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

## 2026-12-01: Pre-public audit (before making the repository public)

Scope: every commit reachable from any ref (main, the v0.1.0 to v1.0.0 tags, and the head of
every pull request, which covers the deleted phase branches): 78 commits. Scanned: the added
lines, commit messages and tag messages.

**Result: clean. Nothing real to remove, and no history rewrite needed.**

| Check | Tool | Result |
|---|---|---|
| Secrets in history | gitleaks 8.30.1 (`gitleaks git --log-opts=--all`) | 2205 hits, all `generic-api-key` on the `authentihash_sha256` field of `tests/fixtures/scent/drivers.jsonl`: public LOLDrivers driver hashes, not secrets. The working-tree scan found 5 more, in untracked `.venv` dependency stubs. |
| API key formats | regex: Anthropic, AWS, GitHub, Slack, Google, PEM private keys, Azure `AccountKey`/SAS, `client_secret` | none |
| Tenant, workspace or subscription GUIDs | GUID regex | none. The GUIDs found are LOLDrivers IDs, Windows audit subcategory GUIDs, Sigma rule IDs, UUIDv5 analytics-rule IDs derived from a fixed namespace (`deploy.py`), and fixture device IDs hashed from the fixture host names (`tests/fixtures/gen.py`). |
| Emails | regex | none. The commit identities are GitHub `noreply` addresses. |
| Hostnames | internal suffixes, `DESKTOP-`/`LAPTOP-` names, this laptop's name and user profile path | only lab and fixture names (`WIN11-LAB-0x`, `SRV22-LAB-DC`, `*.daredevil.local`, `*.lab.internal`, `*.corp` in tests). The build laptop's name and profile path appear nowhere. |
| Public IPs | IPv4 outside RFC 1918, loopback, link-local and documentation ranges | `20.50.60-61.x`: synthetic DNS answers drawn at random by the fixture generator (`gen.py`), not observed traffic. `1.2.3.4`: a placeholder in DD-013's reference. `2.13.0.10`, `5.4.11.1`: version strings. |
| Sensitive files ever committed | file names: `.env`, keys, certificates, `.sys`, `.exe`, `.dll`, `KICKOFF.md` | none. The only binary files ever committed are the four `docs/img` images. |
| Offensive tooling in `lab/` | review of every emulation script and the driver source; grep for P/Invoke, the WFP API, process-kill IOCTLs, injection APIs, downloads, encoded commands | none. The emulations use built-in tools only: `Set-MpPreference`, `New-NetFirewallRule`, `auditpol`, `wevtutil`, `sc.exe`, `Set-Service`/`Stop-Service`, the Sysmon CLI and a hosts-file append. Each calls `Assert-LabHost`. `ddtest.c` is a log-only KMDF stub (no device object, no IOCTLs), and `test-blocklist.jsonl` holds only the documented fake hash. `bcdedit` appears only as a read-only `/enum` and in manual README steps. |
