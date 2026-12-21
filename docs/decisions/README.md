# Architecture decision records

Short records of decisions that shape Daredevil. Format: context, decision, consequences.

| ADR | Decision |
|---|---|
| [0001](0001-mde-p2.md) | Assume Microsoft Defender for Endpoint P2 (trial), with Event Log / Sysmon fallbacks |
| [0002](0002-lab-topology.md) | Two Windows 11 Pro Hyper-V VMs; Server 2022 DC optional |
| [0003](0003-wsc-replay.md) | Emulate fake AV registration with replayed telemetry, not a PoC |
| [0004](0004-name.md) | Keep the name Daredevil |
| [0005](0005-radar-offline-data.md) | Radar API serves offline fixture data by default |
| [0006](0006-license.md) | Apache-2.0 |
| [0007](0007-verdict-model.md) | Verdict model is configurable; offline fixture by default |
| [0008](0008-heartbeat-baseline.md) | Heartbeat: weekday/weekend slots, sparse-slot floor, guard band, live-host check |
| [0009](0009-kingpin-guard.md) | Kingpin guard: two layers, either marker (registry marker required since 0014), no bypass, audited refusals |
| [0010](0010-attack-v20.md) | Current ATT&CK (v20.1) IDs; translated to v16 for Sentinel |
| [0011](0011-host-identity.md) | Host identity: time-bound IP claims with confidence; Echolocation uses ≥ 0.8 |
| [0012](0012-verdict-loop.md) | Verdict: manual read-only tool loop, structured output, rule-based offline case file |
| [0013](0013-project-site.md) | Project site: a second Vite build of `web/`, fed by exported fixture data |
| [0014](0014-watch-the-watcher.md) | Watch the watcher: config-only suppressions, registry marker required, DD-014/DD-015, hash-chained logs, content manifest, API token, host-scoped `run_kql` |
| [0015](0015-new-blindings.md) | New blindings: DD-016 to DD-024, one process-start shape across MDE/Sysmon/4688, replay anything that would break the lab agent |
| [0016](0016-recorded-evidence.md) | Recorded evidence: OTRF/EVTX importers, recordings pinned by URL and SHA-256 (never stored), a RECORDED scorecard tier, DD-025 from the gap it found |
| [0017](0017-always-on.md) | Always on: `watch` alerts on incident transitions, escalates with duration, SQLite outbox with in-order retries, its own heartbeat, host groups as separate passes |
| [0018](0018-stronger-baselines.md) | Stronger baselines: 28-day reference floor, DD-026 telemetry fading, peer baselines inside host groups, ingestion-lag patience and `daredevil lag`, device ID before name |
| [0019](0019-canaries-and-contradictions.md) | Canaries and contradictions: a canary task every sense must see (DD-027), isolation read from the Defender API and checked against DNS (DD-028), a healthy sensor that sends nothing (DD-029) |
| [0020](0020-coverage-map.md) | Coverage map: an expected-host inventory, DD-030 never-heard host, rule health from each rule's own KQL, an ATT&CK layer that only repeats the scorecards |
| [0021](0021-agentic-soc.md) | Agentic SOC: a read-only stdio MCP server, Verdict golden and injection evals in CI, an injection tripwire with a confidence floor, DD-031 machine-speed blinding |
| [0022](0022-platform.md) | Platform: EDR vendor profiles with `edr_scope`, a generic NDJSON source (mappings plus summary rows), a container image, SBOM and provenance attestations on release |
| [0023](0023-azure-lab.md) | An Azure lab on a US$10 budget: one Server 2022 VM, Defender for Servers and Sentinel trials, disk-snapshot checkpoints, address-mapped hosts with a computer-name check |
