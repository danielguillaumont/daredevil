# Platform: other EDRs, any SIEM export, the container image (v10)

## EDR vendor profiles

Most of Daredevil never looked at the EDR's own telemetry: the Windows event log, Sysmon, the
firewall, DNS and sign-ins are the same whichever EDR runs. What changes from vendor to vendor
is what *the EDR sense* is, which product names the Tripwire rules protect, and whether the
rules that read Defender itself make sense. `edr.profile` says which:

| Profile | EDR | Defender-only detections |
|---|---|---|
| `mde` (default) | Microsoft Defender for Endpoint | run |
| `crowdstrike` | CrowdStrike Falcon | skipped |
| `sentinelone` | SentinelOne | skipped |
| `sophos` | Sophos Intercept X | skipped |
| `elastic` | Elastic Defend | skipped |

```bash
uv run daredevil profiles                                   # what each profile runs and skips
uv run daredevil hunt --offline tests/fixtures/ndjson/falcon_blinded --profile crowdstrike
```

A detection's `edr_scope` (in `detection.yaml`) is `any` or `defender`. Ten detections are
`defender`: they read Defender Antivirus events (DD-004, DD-005, DD-006, DD-020, DD-021, DD-022,
DD-024), MDE device tags (DD-014), sensor health (DD-029) or the Defender API (DD-028). The rest
run under every profile, and the product catalog (`security_products.yaml`) now lists Falcon and
Sophos binaries, services and cloud domains next to the others, so WFP filters, service stops,
DNS sinkholes and the other blinding moves are caught against any of them. Entries not
confirmed on a primary source are marked `VERIFY-IN-LAB`.

## Generic NDJSON source

`--offline` takes a fixture directory *or* a folder of `*.ndjson` / `*.jsonl` (optionally
gzipped) from any SIEM. Two kinds of rows:

- **Raw events**, read through a mapping: `ecs` (Elastic, Winlogbeat / Elastic Agent field
  names) or `splunk` (Splunk JSON export, Windows add-on field names), or your own YAML file
  (`ndjson.mapping`). A mapping names the time, host, event ID, channel, provider and event data
  fields, and its rules turn rows into Daredevil tables (`SecurityEvent`, `Event`) or the EDR
  sense. See `src/daredevil/data/mappings/`.
- **Summary rows** for history, which is how baselines get weeks of data without weeks of raw
  events: `{"window_start", "host", "sense" or "channel", "count"}` or the wide form
  `{"window_start", "host", "senses": {...}, "channels": {...}}`. For example in Splunk:
  `... | bin _time span=15m | stats count by _time, host, sense | rename _time as window_start`.

An optional `export.yaml` names the export, its mapping and whether it is synthetic; an optional
`hosts.ndjson` lists hosts. Rows no rule matches are counted as unmapped and skipped. An unmapped
EDR is a silent EDR, so check a new mapping with `daredevil hunt --json` on a quiet day first.

`daredevil export ndjson FIXTURE OUT` writes any fixture in this shape. The gate fixture
`tests/fixtures/ndjson/falcon_blinded` is a Falcon estate exported from Elastic: a stopped Falcon
service, weakened auditing and cleared logs on one host, and on another a WFP filter that cuts
Falcon off while the host carries on. Under `--profile crowdstrike` it raises DD-008, DD-010,
DD-009, DD-003, DD-001 and DD-002 and nothing else (`tests/unit/test_platform_v10.py`).

## Container image

```bash
docker build -t daredevil .
docker run --rm daredevil demo
docker run --rm -v "$PWD/export:/data:ro" daredevil hunt --offline /data --profile crowdstrike
```

The image carries the detections, fixtures, replays and eval cases, runs as an unprivileged
user, and installs only the locked runtime dependencies. Releases push it to
`ghcr.io/danielguillaumont/daredevil:<version>`.

## SBOM and provenance

Every `v*` tag (`.github/workflows/release.yml`) attaches the wheel, the sdist and a CycloneDX
SBOM of the locked runtime dependencies (`daredevil-<version>.cdx.json`) to the release, and
attests the build provenance of every asset and of the image with GitHub artifact attestations
(`actions/attest`). The SBOM lists Python packages; the base image's OS packages are not in it.

```bash
gh attestation verify daredevil-10.0.0-py3-none-any.whl --repo danielguillaumont/daredevil
gh attestation verify oci://ghcr.io/danielguillaumont/daredevil:10.0.0 --repo danielguillaumont/daredevil
```
