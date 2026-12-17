# 0022: Platform: vendor profiles, a generic NDJSON source, signed releases (v10)

- Status: accepted
- Date: 2026-12-17

## Context

The [v1 review](../critique-v1.md) called Daredevil "a reading exercise" for a non-Defender
shop (2.9). Yet most of what it watches never depended on Defender: the Windows event log,
Sysmon, the firewall, DNS and sign-ins are the same whichever EDR runs, and Echolocation only
needs *some* EDR sense to fall silent while the others carry on. What was Microsoft-only was
the data path (Sentinel tables), a handful of rules that read Defender itself, and a product
catalog without CrowdStrike or Sophos. Releases also shipped without an SBOM or provenance,
which a security tool asking for read access to a SIEM should not.

## Decisions

1. **Profiles, not forks.** `edr.profile` names the estate's EDR (`mde`, `crowdstrike`,
   `sentinelone`, `sophos`, `elastic`). A detection's `edr_scope` is `any` or `defender`; under
   a non-Defender profile the ten Defender-scoped rules are skipped and reported as not
   applicable, never silently dropped. Everything else runs unchanged.
2. **The catalog grows, carefully.** Falcon and Sophos binaries, services and domains are added
   with their sources; what isn't confirmed on a primary source is `VERIFY-IN-LAB`. Falcon isn't
   in EDRSilencer's list (it protects its own processes); the entries serve the profile.
3. **One generic source for every SIEM.** `--offline` accepts a folder of NDJSON. Raw events go
   through a small declarative mapping (`ecs`, `splunk`, or your own YAML); history comes as
   summary rows (a stats export), because a 28-day baseline from raw events would be gigabytes.
   Unmapped rows are counted, not guessed: an unmapped EDR would look like a silent one.
4. **Fixtures and exports are the same thing.** `daredevil export ndjson` writes any fixture in
   that shape, and reading it back finds the same thing (tested on three scenarios). The gate
   export is a Falcon estate generated from the same world as every other fixture.
5. **The release proves where it came from.** A Dockerfile (offline-first, unprivileged,
   locked runtime dependencies) is built and smoke-tested in CI. A `v*` tag pushes the image to
   GHCR, attaches the wheel, sdist and a CycloneDX SBOM, and attests the provenance of every
   asset and of the image with GitHub artifact attestations. First-party actions only for the
   attestations; the image is built and pushed with the Docker CLI.

## Consequences

- Gate: `tests/fixtures/ndjson/falcon_blinded` under `--profile crowdstrike` raises the
  Tripwire findings (DD-003, DD-008, DD-009, DD-010) and Echolocation (DD-001, DD-002), and no
  Defender-only rule runs (`tests/unit/test_platform_v10.py`).
- Live hunting is still Sentinel only: the NDJSON source is offline replay of an export, not a
  connector to Splunk or Elastic.
- The SBOM covers Python packages, not the base image's OS packages.
- The vendor event names in the mappings and the new catalog entries are LAB-PENDING.
