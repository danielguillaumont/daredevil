# 0014: Watch the watcher (v2)

- Status: accepted
- Date: 2026-12-17
- Supersedes: part of [0009](0009-kingpin-guard.md) (decision 2, "either marker is enough")

## Context

The [v1 review](../critique-v1.md) asked what happens if someone turns Daredevil against
its owner. Four answers were bad:

1. A local admin could exempt their own host. `daredevil-ignore` was read from Defender
   device tags, and a device can set its own tag through the `DeviceTagging` registry value.
   Local admin is the precondition for every attack Daredevil covers.
2. Nothing watched Daredevil's own rules, data collection rule or watchlist.
3. Daredevil's read identity and its Radar API could map every host's blind spots, and
   `run_kql` could read any host in the workspace.
4. Logs and content could be changed without a trace: the Kingpin audit log was plain JSON
   lines, and a weakened rule looked like any other file.

## Decisions

1. **Suppression comes from config only.** `suppressions:` entries name one host, an owner,
   a reason and an expiry. Expired entries stop working and are printed on every hunt. Tags
   in telemetry suppress nothing; DD-014 reports a control tag instead.
2. **The Kingpin guard needs the registry marker by default**
   (`kingpin.require_registry_marker: true`). The device tag alone clears the guard only when
   an operator turns that off.
3. **DD-015** watches `SentinelAudit` and `AzureActivity` for Daredevil rules deleted or
   disabled, its DCR deleted or rewritten, and its watchlists changed.
4. **Hash-chained logs** (`daredevil.audit`): Kingpin's audit log and a new query log, which
   records every KQL statement Daredevil sends with the operator and time range.
   `daredevil audit verify` names the first removed or edited line.
5. **Content manifest**: `detections/MANIFEST.sha256`, checked in CI and by
   `daredevil verify`.
6. **Radar API token**: required when bound off loopback; the server refuses to start
   without one. Bearer header for scripts, an HttpOnly cookie set by `/auth` for browsers.
7. **`run_kql` must be bound to the case host**, checked by a tokenizer that fails closed
   (`verdict/kqlscope.py`), on top of the read-only check.
8. **Least-privilege role** (`deploy/roles/daredevil-reader.json`), kept in step with the
   tables the code queries by a unit test.

## Consequences

- An operator who relied on the `daredevil-ignore` tag must move those hosts into
  `suppressions:` with an expiry. The tag now raises DD-014.
- A hash chain is tamper *evidence*. Someone who can rewrite the whole file can rebuild it;
  forward the logs to a SIEM or pin the head hash elsewhere.
- The `/auth?t=` browser sign-in puts the token in the browser history of the machine that
  uses it. For anything beyond a lab, put an authenticating reverse proxy in front.
