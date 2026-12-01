# 0003: KP-DECEIVE-WSC uses replayed telemetry

- Status: accepted
- Date: 2026-12-01

## Context

DD-004 detects a fake antivirus product registered with Windows Security Center so that
Defender steps down into passive mode. Public proofs of concept for this abuse exist, but they
are third-party offensive code that manipulates undocumented WSC interfaces.

## Decision

Kingpin emulates KP-DECEIVE-WSC with a `replay` emulation type instead of running a PoC. A
fixture of the expected telemetry (registration event, Defender state change, missing software
install) is injected:

- **Offline:** into the fixture telemetry source.
- **Live:** sent to a custom Log Analytics table through the Logs Ingestion API, with every
  row carrying `DaredevilReplay = true` and evidence labelled `replay`.

## Consequences

- No third-party exploit code in a public portfolio repository, and nothing to quarantine.
- The replay proves the detection logic, not the attacker's ability to register; the scorecard
  marks replayed techniques so readers can tell the difference.
- A real PoC run inside an isolated VM stays possible later as a separate, documented decision.
