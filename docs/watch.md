# Always on: `daredevil watch`

`watch` turns Daredevil from a hunt you run into a service that tells you. Every
`watch.interval_minutes` it hunts, folds findings into **incidents**, and sends an alert only
when something changes: an incident opens, gets worse, or ends. Design:
[ADR 0017](decisions/0017-always-on.md).

```bash
uv run daredevil watch run                         # live loop (needs DAREDEVIL_WORKSPACE_ID)
uv run daredevil watch run --once                  # one run with an exit code, for a scheduler
uv run daredevil watch replay --offline tests/fixtures/watch_week --hours 40 --step 1h
uv run daredevil watch status                      # open incidents, queued alerts, last runs
uv run daredevil watch test                        # send a test alert to every output
```

## Incidents and alerts

An incident is one host's episode. A finding joins the host's open incident if it starts
within `correlation.case_window_minutes` of its last activity, so DD-003 (WFP filter),
DD-002 (EDR gap) and DD-001 (blinded host) in the same hour are **one** alert.

| Alert | When |
|---|---|
| `opened` | a new incident |
| `escalated` | a more severe finding joined, or the incident lasted past a step in `escalate_after_minutes` (default 60 and 240: one severity level each) |
| `resolved` | nothing new for `resolve_after_minutes`: no new finding and no ongoing gap still growing |
| `heartbeat` | every `heartbeat_minutes`: watch is alive. Alert on its **absence** |

From `watch replay` on the bundled week (SIMULATED):

```text
2026-11-08 16:00 opened    WIN11-LAB-01 high     DD-009  Event log cleared: Security, System logs cleared by labadmin
2026-11-08 17:00 resolved  WIN11-LAB-01 high     DD-009
2026-11-09 10:00 opened    WIN11-LAB-02 medium   DD-012  Microsoft-Windows-PowerShell/Operational silent for 30 min
2026-11-09 11:00 escalated WIN11-LAB-02 high     DD-012  ... silent for 90 min
2026-11-09 14:00 escalated WIN11-LAB-02 critical DD-012  ... silent for 270 min
```

## Outputs

```yaml
watch:
  outputs:
    jsonl: state/alerts.jsonl
    webhooks:
      - {name: soc, format: slack, url_env: DAREDEVIL_SLACK_URL}     # or teams, generic
    syslog:
      - {name: siem, host: 10.0.0.5, port: 514, protocol: udp, format: cef}  # or rfc5424 (JSON body)
```

- **Webhook URLs are secrets**, so the config names an environment variable. `https://` only
  (plain `http://` for loopback). Teams gets an Adaptive Card, the format Teams workflow
  webhooks accept; Slack gets `text` plus a `mrkdwn` block; `generic` is the alert as JSON.
- **Syslog** is RFC 5424 with an ArcSight `CEF:0` body (`dhost`, `act`, `cs1` incident,
  `cs2` detections, `cs3` ATT&CK), or the alert as JSON.
- A failed send stays in the SQLite outbox and is retried, in order, on the next run. After
  `max_delivery_attempts` it is dropped and the run exits 3.

## Exit codes (`watch run --once`)

| Code | Meaning |
|---|---|
| 0 | nothing open at `watch.fail_on` (default `high`) or above |
| 4 | an open incident at `fail_on` or above |
| 3 | a detection failed, or an alert was dropped after its retries |
| 2 | bad setup (no source, unreadable fixture) |

## Host groups

Servers should alert faster than laptops that sleep. A group overrides detection thresholds
(`heartbeat`, `tripwire`, `blinding`, `echolocation`, `scent`) for the hosts it matches; the
first matching group wins and every other host uses the defaults. `hunt` and `watch` both
apply them.

```yaml
host_groups:
  - name: servers
    match: {kinds: [server], hosts: ["SRV-*"], tags: [tier0]}
    overrides:
      heartbeat: {min_windows: 1}      # one quiet window is enough on a server
```

## Running it as a service

Linux (systemd), with the workspace and webhook in an environment file only root can read:

```ini
# /etc/systemd/system/daredevil-watch.service
[Unit]
Description=Daredevil watch
After=network-online.target

[Service]
WorkingDirectory=/opt/daredevil
EnvironmentFile=/etc/daredevil/watch.env
ExecStart=/opt/daredevil/.venv/bin/daredevil watch run
Restart=always
User=daredevil

[Install]
WantedBy=multi-user.target
```

Windows: a scheduled task every 15 minutes running `daredevil watch run --once`; the state file
carries incidents between runs, so each run alerts only on changes.
