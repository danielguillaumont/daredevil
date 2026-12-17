# Coverage map

`daredevil coverage` answers the question every other command assumes: **what should be seen,
and is it?** It is read-only: it reads the inventory, per-window counts and table freshness, and
changes nothing.

```bash
uv run daredevil coverage --offline tests/fixtures/coverage_gaps        # the v8 gate scenario
uv run daredevil coverage --inventory cmdb-export.csv --days 7          # live workspace
uv run daredevil coverage --json --markdown coverage.md --strict        # CI: exit 1 on blind spots
uv run daredevil export layer                                           # docs/attack-layer.json
```

## Inventory

Set `coverage.inventory` (or pass `--inventory`) to the hosts that should exist:

- a **CSV** with a header and a host column (`host`, `hostname`, `name`, `displayName`,
  `deviceName`, `computer` or `computerName`; optional `owner`, `group`, `os`), or
- an **Entra ID device export** (Graph `/devices` JSON); disabled devices are not expected.

Names are reduced to the upper-case short name, like every other host key. Without an
inventory, coverage still reports every host the senses know about, but it cannot find a host
that nothing sees.

## Host statuses

| Status | Meaning | What to do |
|---|---|---|
| `never_seen` | In the inventory, no sense saw it | Retired? Remove it. Otherwise find out why nothing sees it |
| `no_edr` | Other senses see it, the EDR never did ([DD-030](../detections/DD-030-never-heard-host/README.md)) | Onboard it; if it was offboarded, treat it as an incident |
| `partial` | The EDR sees it, a host-local sense (`coverage.host_local_senses`) never reported | Fix event log or Sysmon collection for that host |
| `covered` | Every host-local sense reported | Nothing |

A host the senses see that the inventory doesn't list is flagged *seen but not in the
inventory*.

## Rule health

For each detection, the tables its KQL reads (comments ignored) and when each table last had a
row. A rule is **dead** when none of its tables has data, **degraded** when some are missing or
older than `coverage.stale_hours` (24), **ok** otherwise. A rule over a table that stopped
arriving never fires and never errors, so this is the only place it shows. The idea comes from
[deadair](https://pkg.go.dev/github.com/alephnull-sh/deadair), which watches SIEM rules for
missing data.

Offline, fixtures hold per-window counts rather than tables, so a table counts as seen when
the sense or channel it feeds had events (`FIXTURE_TABLE_KEYS` in `sources/fixture.py`).

## ATT&CK Navigator layer

`daredevil export layer` writes [`attack-layer.json`](attack-layer.json): every technique a
detection maps to, scored by the strongest evidence for any of them. 1 written, 2 simulated
(fixture replay), 3 recorded (public recordings), 4 lab. The tiers come from the committed
scorecards, so the layer never claims more than they do. CI fails if it is out of date.

## Handle with care

The report is a map of where you are blind. Treat its output like the Radar API (threat model
T4 and T12): don't publish it, and keep `--markdown` files out of shared folders.
