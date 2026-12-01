# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it privately through
GitHub's [private vulnerability reporting](https://github.com/danielguillaumont/daredevil/security/advisories/new)
(Security tab → "Report a vulnerability").

Include what you found, how to reproduce it (offline against a bundled fixture, if possible), the
version (`uv run daredevil --version`) and the impact you expect. Redact tenant, subscription and
workspace IDs, hostnames and any production telemetry.

What to expect:

- an acknowledgement within 5 working days;
- an assessment and a fix plan, or a reasoned "not a vulnerability", within 30 days;
- credit in the advisory and the CHANGELOG if you want it.

This is a one-maintainer open-source project with no bug bounty.

## Supported versions

Only the latest release gets security fixes.

## In scope

- The Python service and CLI (`src/daredevil`), including the Radar API (`daredevil serve`) and
  the Verdict tool loop (its queries must stay read-only).
- The Kingpin guard (`src/daredevil/kingpin/guard.py`): any way to run an emulation against a
  host that is not on the allow-list **and** marked as a lab host is a vulnerability.
- The web app and the project site (`web/`), the GitHub Actions workflows and the Bicep templates.
- A detection that can be trivially bypassed is a valid report too, but it is usually better
  filed as a [detection proposal](https://github.com/danielguillaumont/daredevil/issues/new/choose).

The threat model is in [`docs/threat-model.md`](docs/threat-model.md).

## Safety posture

Daredevil is defensive. Its lab component, Kingpin, proves detections by emulating attacks, so
the rules for it are strict and enforced in code:

- **Lab hosts only.** The guard refuses any host that isn't both in `kingpin.allowed_hosts` and
  carrying the `daredevil-lab` marker. There is no `--force` or bypass flag, and the guard is
  held to 100% test coverage in CI.
- **Built-in tools only.** Emulations use Windows' own cmdlets and tools (firewall cmdlets,
  `Set-MpPreference`, `wevtutil`, `auditpol`, service control) or vetted Atomic Red Team tests.
  The repository contains no EDR-killing tool, no WFP-API silencing tool and no exploit.
- **No real vulnerable drivers.** Bring-your-own-vulnerable-driver is emulated with a benign,
  self-built, test-signed driver whose hash is added to a *test copy* of the blocklist. No real
  vulnerable or malicious driver is included, downloaded or loaded. The repository holds
  LOLDrivers *hashes* (public metadata) for detection, never driver binaries.
- **Reversible and audited.** Every technique has a `revert.ps1`, the runner refuses one without
  it, and every run is appended to `kingpin/audit.jsonl`.
- **Recommend, never act.** Verdict's AI tools are read-only queries. No response or containment
  action runs automatically.
- **No secrets in the repository.** Configuration comes from `.env` (gitignored) and environment
  variables; the history was scanned with gitleaks before the repository was made public
  ([`docs/dev-notes.md`](docs/dev-notes.md)).

If you find something in the repository that contradicts this posture, please report it as a
vulnerability.
