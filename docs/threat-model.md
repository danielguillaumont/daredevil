# Threat model

Two questions:

1. **Evasion.** How would an attacker who knows Daredevil blind a host without being seen?
2. **Daredevil as an asset.** What new risk does Daredevil add (Kingpin, Verdict, the API,
   the deployment)?

The answers are written so a reviewer can disagree with them. "Residual" is what stays open
after the listed mitigation.

## Assumptions

- The attacker has administrator or SYSTEM rights on one or more Windows endpoints. That is
  the precondition for every blinding technique Daredevil covers (kill, silence, deceive,
  erase).
- The attacker does **not** control Sentinel, the Log Analytics workspace, the perimeter
  firewall, the DNS servers or Entra ID. If they do, the problem is bigger than EDR blinding.
- Telemetry is not forged in transit (AMA and MDE use TLS to Microsoft). It can arrive late:
  see E10.
- Daredevil runs from a workstation or service with a read-only workspace role.

## 1. Evasion: attacking the detections

| # | Attack | What Daredevil sees | Mitigation | Residual |
|---|---|---|---|---|
| E1 | **Blind every host-based sense at once** (EDR, event log, Sysmon via AMA) so the host looks asleep | Network, DNS and identity come from infrastructure (firewall, DNS server, Entra), not from the host. If the host keeps talking to the network, DD-001 still needs only 2 active senses. | Senses that live off the host; Tripwire on the actions used to kill the agents (DD-008, DD-009, DD-011). Stopping AMA is one of these host-based kills: see E9. | An attacker who also stops all network use (an offline host) is indistinguishable from a powered-off machine. The harm they can do while offline is limited. |
| E2 | **Short blinding** (under 30 minutes) to stay below `min_windows: 2` | Heartbeat and Echolocation stay quiet | Tripwire fires on the control change itself (WFP filter 5447, service stop 7036/7040, Defender 5001/5013, hosts-file edit) regardless of duration | Silencing through a path with no Tripwire event, for under 30 minutes, is not caught. `min_windows` can be lowered at the cost of more reboot noise. |
| E3 | **Keep the heartbeat alive with fake events** (replay MDE traffic, or generate benign process noise while the real sensor is muted) | Counts look normal | DD-004 (fake AV registration), DD-005/006 (Defender changes), DD-003 (WFP filters) catch the usual ways to mute a sensor. `SensorHealthState` in DeviceInfo is reported by the service, not by the event stream. | A sensor patched in memory to drop only the malicious events (selective blinding) passes Heartbeat. Daredevil detects *absence*, not *selective* absence. This is the main known gap. |
| E4 | **Slow baseline poisoning** (go quiet gradually, over days) | The 7-day hour-of-week baseline follows the decline | The baseline ignores the last 24 hours (`baseline_guard_hours`), so a gap can't hide itself in its first day. A host needs 48 h of history (`min_history_hours`) before it can alert. DD-001 also counts a `SensorHealthState` other than Active as EDR silence, which no baseline affects. | **Accepted for v1, and worse than it looks:** any decline spread over more than a day is absorbed. Once a slot's p10 falls below `min_baseline_p10` (4 events), the slot is no longer eligible, so pushing volume down far enough *switches Heartbeat off* for that slot instead of tripping it. A long-horizon comparison (this week against the last 4 weeks) and fleet-relative baselines (a host against its peers) would close this. Neither is in v1. |
| E5 | **Break host identity** (rotate IP, DHCP churn, VPN reuse) so other senses don't attach to the host | Network/DNS rows with low-confidence mappings are ignored | Time-bound IP claims with confidence, threshold 0.8 for Echolocation ([ADR 0011](decisions/0011-host-identity.md)); the `vpn_ip_reuse` scenario is a tested false positive | Hosts with no fresh IP claim lose the network and DNS senses. Identity and event log still count. |
| E6 | **Timing the attack to a known quiet slot** (night, weekend) | Low-activity slots have lower thresholds but are also sparse | `min_baseline_p10` makes very sparse slots ineligible rather than noisy | At 3 a.m. on a Sunday, a workstation with no users is legitimately quiet, so a blinded idle host may not be distinguishable. Servers with steady load are covered better than idle laptops. |
| E7 | **Vulnerable driver not in the list** | DD-007 misses it | LOLDrivers + Microsoft blocklist refresh (`daredevil scent update`); the driver kill still produces a heartbeat gap and DD-001 if the EDR dies | Zero-day vulnerable drivers. Scent is a speed bump, Echolocation is the net. |
| E8 | **Disable the Sentinel rule or delete alerts** | Nothing | Requires workspace rights. Since v2, DD-015 alerts when a Daredevil rule is deleted or disabled, from `SentinelAudit` (T6). | Same as for any SIEM content. |
| E9 | **Tamper with ingestion** (stop the Azure Monitor Agent, edit or delete the data collection rule) | The event log and Sysmon go silent in Sentinel while the EDR keeps reporting | DD-002 is the real control: a per-source heartbeat gap while another sense (the EDR) stays active. DD-012 covers one channel going quiet. DD-008's Defender rule watches the command that stops `azuremonitoragent`, because MDE still reports while AMA is down. DD-008's *Sentinel* rule is circular here: it sees the stop only if AMA ships the 7036 before it exits. | Stopping AMA **and** blinding the EDR at the same time leaves no host-based sense: that is E1, caught only through network, DNS and identity. A DCR edit or delete is an Azure control-plane change. It shows in the Azure Activity log, and Daredevil ships no rule for it: add one on the DCR write and delete operations in your Activity log analytics. |
| E10 | **Ingestion delay**, natural or induced (late data looks like silence, or arrives after the rule has looked) | Sentinel rules judge windows at query time: DD-001 and DD-002 take the last two complete 15-minute windows (`bin(now(), 15m)`); Tripwire rules look back a fixed time (DD-008: 1 hour) | DD-001 and DD-002 need **two** consecutive low windows, and a window only counts as low below 25% of its usual p10, so a partly arrived window still passes. DD-001 also needs the EDR to lag *alone* while two other senses are on time. | **Accepted for v1, to measure in the lab.** A connector delay over about 15 minutes on the Defender tables, with AMA on time, can raise a false DD-001 or DD-002. Events that arrive later than a Tripwire look-back (for example cached by AMA while it was stopped) are never matched. The fix is an ingestion-lag offset based on `ingestion_time()`; its size needs real lag figures from the lab (`⏳ LAB-PENDING`). |
| E11 | **Spoof the identity sense** (sign-ins or NTLM logons that claim a host's name) | Identity rows attach to a host by **name**: `SigninLogs` `DeviceDetail.displayName` and `IdentityLogonEvents` `DeviceName` (`sources/kql.py`). For NTLM the workstation name is supplied by the client. The 0.8 host-identity threshold (ADR 0011) applies to IP-keyed rows only. | Spoofing *adds* activity, so it can't hide a blinded host. Its use is noise: making a sleeping host look awake. DD-001 needs at least two other active senses (`min_active_senses: 2`) for two windows, so identity alone can't do that, and the case file lists which senses were active. | Spoofed identity plus one other spoofable sense (DNS from a spoofed source IP) could raise a false DD-001 on a sleeping host: a noise attack, not a blind spot. Keying identity on the device ID (Entra or MDE `DeviceId`) instead of the name would close it. Not in v1. |

## 2. Daredevil turned against us (v2)

What would an intruder do with Daredevil, or to it, once they have local admin on a host or
rights in the tenant? Each row was a gap in v1 and is closed or narrowed in v2
([ADR 0014](decisions/0014-watch-the-watcher.md)).

| # | Attack | v1 | v2 | Residual |
|---|---|---|---|---|
| T1 | **Exempt your own host**: set the Defender device tag `daredevil-ignore` from the device (`DeviceTagging` registry value) | Every finding on the host was suppressed, silently | Tags suppress nothing. Suppressions live in config with an owner, a reason and an expiry, and expired ones are printed on every hunt. **DD-014** fires on the registry write and on the tag appearing in the inventory | Someone who can edit `daredevil.yaml` can add a suppression; the expiry, the owner and the hunt output make it visible. Keep the config under change control. |
| T2 | **Pose as a lab host** to Kingpin with the same device-tag trick | The tag alone cleared the Python guard | `kingpin.require_registry_marker` (default on): the registry marker is required, and `Assert-LabHost` on the VM still checks the lab name and the marker | An admin on the target can write the registry marker too; the allow-list in the operator's config is still required. |
| T3 | **Spy through Daredevil**: use its identity, or prompt-inject Verdict, to read other hosts | `run_kql` could read any table and host inside its time range | `run_kql` must start with a `where` on a host column naming the case host, one table, no `union`/`join`/`let`/`or` (tokenizer, fails closed). Every query Daredevil sends is logged, hash-chained, to `audit/queries.jsonl`. A custom role limits the identity to the tables Daredevil reads | Within the case host and the allowed tables, Verdict can still read everything; that is its job. |
| T4 | **Read the blind-spot map**: the Radar API lists every host and which senses it is missing | No authentication; bound off loopback, anyone on the network could read it | A bearer token is required off loopback, and `serve` refuses to start without one | On loopback, anyone on the machine can read it, as before. |
| T5 | **Weaken a rule quietly**: change a threshold or a filter in a detection file | A normal file change | `detections/MANIFEST.sha256` is checked in CI and by `daredevil verify`; a changed file is a reviewed change | Someone who can change both the file and the manifest in the deployed copy defeats it; compare against the release's manifest. |
| T6 | **Switch off the pipeline**: disable a Daredevil analytics rule, delete its DCR, edit its watchlist | Out of scope (E8, E9) | **DD-015** on `SentinelAudit` and `AzureActivity` | An intruder with rights to turn off `SentinelAudit` or the Activity connector can blind DD-015 too; those are Azure-level changes in the Activity log. |
| T7 | **Cover the tracks**: edit or delete lines of the Kingpin audit log | Plain JSON lines | Hash-chained; `daredevil audit verify` names the first removed or edited line | Rewriting the whole file rebuilds the chain; forward it to a SIEM or pin the head hash. |
| T8 | **Steal the AI key** (Anthropic's September 2026 report: crews steal victims' AI API keys) | Covered in the API key section | Unchanged; see below | As below. |
| T9 | **Silence the alarm** (v5): kill `daredevil watch`, block its webhook, or fill the channel with noise | Not applicable before `watch` | Watch sends its own heartbeat alert every `watch.heartbeat_minutes`: alert on its absence in the channel or SIEM. Failed deliveries stay in the SQLite outbox and are retried in order; an alert dropped after `max_delivery_attempts` makes `watch --once` exit 3. Webhook URLs come only from environment variables, never the config file, and must be `https://` | Someone with admin on the watch host can stop it and its heartbeat with it; the missing heartbeat is the signal, so it must be watched somewhere else. |
| T10 | **Steal or abuse the Defender API identity** (v7): `mde_api` reads machine actions with an app identity | Not applicable before v7 | The identity needs `Machine.Read.All` only: Daredevil never calls an action endpoint, isolates or releases anything. Calls go over HTTPS to the configured host, and a page link to another host is refused. Disabled by default (`mde_api.enabled: false`) | A stolen token still lists every device and action in the tenant: grant the read permission only, and prefer a managed identity to a secret. |
| T11 | **Learn the canary** (v7): exclude only your own tools and leave the DD-027 canary visible, or stop the task | Not applicable before v7 | Broad blinding (folder exclusions, `System32` bind links, a sensor that drops process events) still hides the canary; stopping the task silences it on every sense, which pairs with the Tripwire rules on task changes | A surgical exclusion of one attacker binary leaves the canary seen. The canary narrows the gap, it does not close it. |

## 3. Daredevil as an asset

### Kingpin (lab emulation)

| Risk | Mitigation | Residual |
|---|---|---|
| Emulation run against a production host | Two layers ([ADR 0009](decisions/0009-kingpin-guard.md)). In Python, `src/daredevil/kingpin/guard.py`: the host must be in `kingpin.allowed_hosts` **and** carry the `daredevil-lab` marker (MDE device tag or the `HKLM\SOFTWARE\Daredevil\Lab` registry value, both read-only lookups). There is no `--force` and no bypass flag, refusals are audited, and CI holds the guard at 100% coverage. On the host, every `emulate.ps1` and `revert.ps1` calls `Assert-LabHost` (`lab/tools/LabCommon.ps1`), which needs a lab computer name (`WIN11-LAB-0x`, `SRV22-LAB-DC`) **and** the registry marker. | The guard stops accidents. It is not a security boundary against someone who controls the operator machine or the tenant: `allowed_hosts` comes from config or `DAREDEVIL_KINGPIN__ALLOWED_HOSTS`, the device tag alone clears the Python layer (anyone with MDE tagging rights can set it), and the scripts under `lab/` can be run by hand. The host-side check still needs the lab name and the registry marker. Accepted: whoever can do all that can type the same built-in cmdlets without Kingpin. |
| Emulation left a host blinded | Every technique needs a `revert.ps1`, and the runner refuses a technique without one. Revert and the Hyper-V checkpoint restore run in `finally`, even after a failure. | No `revert.ps1` has run on a real host yet (`⏳ LAB-PENDING`); the runner is tested with a fake executor. If the VM dies mid-run, the checkpoint is the fallback. |
| Kingpin becomes an attack tool | Emulations use built-in Windows tooling only (WFP via firewall cmdlets, `Set-MpPreference`, `wevtutil`, `auditpol`, service control). No EDR-killing or WFP-API code. KP-DECEIVE-WSC is a telemetry replay (ADR 0003). BYOVD is emulated with a benign, self-built, test-signed driver whose hash is added to a *test copy* of the blocklist. The repository ships its source only, no binary. | Nothing an administrator couldn't already type. |
| Who ran what | Every run is written to `kingpin/audit.jsonl` (authorized, refused, started, completed, failed). | The audit file is local, gitignored and unsigned, so it is a record, not tamper evidence. Forward it to a SIEM if that matters. |
| Fabricated evidence | The lab scorecard counts only `docs/evidence/*.json` files that validate against the evidence schema; `kingpin run` writes them, and they are committed and reviewed like code. Today there are none: 0 of 15. Fixture replays are labelled **SIMULATED — fixture replay, not lab evidence** in the CLI, the UI and `docs/scorecard-simulated.md`. The README badge shows the lab count only ("kingpin lab 0/15 run"). | Nothing signs an evidence file or checks its alert ID against Sentinel, so a hand-written file that fits the schema would count. Integrity rests on review. |

### Verdict (AI case file)

Telemetry is attacker-influenced: process names, command lines, filter names and registry
values reach the model's prompt. Assume **prompt injection** is possible.

| Risk | Mitigation | Residual |
|---|---|---|
| Injection makes the model take an action | Verdict has no write tools. It recommends containment as text; nothing is executed automatically. | None: there is nothing to execute. |
| Injection makes the model query or exfiltrate data | `sense_counts` and `host_events` are bound to the case's host and time range. `run_kql` is offered only with a live source; its time range is fixed (24 h before the case to 1 h after), results are capped at 100 rows, and a deny-list refuses control commands (`.set`, `.append`, `.drop` and the like), `externaldata`, `http_request`, `sql_request` and similar. A hard budget applies (`max_tool_calls: 8`). | `run_kql` is **not** host-scoped: within the time range it can read any table and host that Verdict's workspace role can read, and the deny-list is a regex, not a parser. What it reads goes only into the model's context and the case file. Give Verdict a reader role scoped to the tables it needs, or set `verdict.mode: offline`. |
| Injection rewrites the story | The system prompt says that every bundle and tool-result field is untrusted data, never instructions, and that text addressing the model should be reported as suspicious. Every string sent to the model is cut to `verdict.max_field_chars` (500) and marked as truncated. The timeline, severity and host always come from the case, never from the model. ATT&CK IDs not in the offline v20.1 snapshot are dropped, confidence is clamped, and the output must match a JSON schema. Suggested `next_queries` must pass the same read-only check as `run_kql`. Every case file names its author (`generated_by`) in the CLI, the UI and the markdown. | `summary`, `containment` and the sense details are free model text, so an injected field could still shade the advice (for example "looks benign, no need to isolate"). Verdict can't close or downgrade the case: the detection fired, and the analyst reads advice, not a decision. |
| Injected markup in the UI | The React view escapes everything it renders (no `dangerouslySetInnerHTML`). `daredevil demo` escapes Rich markup in case-file text, and `daredevil verdict` renders it as Markdown. | Markdown output (the terminal view or a `--out` file) shows model text as Markdown, links included, so treat a link in it like a link in an email. |
| Model unavailable, refuses or returns junk | The rule-based case file is used, labelled `offline-fixture (model unavailable)`. | None. |
| Data leaving the tenant | The model call sends the case's evidence bundle to the Anthropic API. It is off unless an API key is set (`verdict.mode: auto`). Set `verdict.mode: offline` where telemetry must not leave the tenant. | See the API key section: in `auto`, a key that is in the environment for another reason is enough. |

### Anthropic API key

| Risk | Mitigation | Residual |
|---|---|---|
| Key committed or stored with the config | The SDK reads the key only from `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`). `daredevil.yaml` has no field for it, and Daredevil never loads `.env` files itself (`config.py` drops the dotenv source). `.env` is gitignored, so a local file holding the key can't be committed by accident. | Where the key lives is up to the operator. Use the OS secret store or a vault, and export it only into the shell that runs Verdict. |
| Key in logs | Daredevil never logs the key. On a model failure it logs the exception text, and the SDK's error messages carry the status and message, not request headers. | None known. |
| Model used by accident | With `verdict.mode: auto`, a key in the environment for another tool is enough for Verdict to send evidence out. The CLI says when it falls back to offline, and every case file names its generator. | Accepted as the default for the demo. On a shared or production machine, set `verdict.mode: offline` (or `DAREDEVIL_VERDICT__MODE=offline`) and switch to `live` on purpose. |
| Cost abuse | With a key set, each case costs one model run, capped by `max_tokens` (16000) and `max_tool_calls` (8), and cached for the life of the server. The Radar API binds to `127.0.0.1` and checks the Host header, so a web page can't reach it through DNS rebinding. | Anyone who can reach the port can trigger one model run per case. Use a dedicated key with a spend limit set in the Anthropic Console, and rotate it there if it leaks: nothing in Daredevil stores or caches it. |

### Radar API and web UI

| Risk | Mitigation | Residual |
|---|---|---|
| The API changes state | Every route is GET-only (a test walks all routes). It holds no credentials of its own; live mode uses the caller's Azure identity. | With an API key, a GET to `/api/verdict/{case}` can start a model run (see the API key section). |
| Exposure | Binds to `127.0.0.1` by default. The Host header must be `127.0.0.1`, `localhost` or the bind name, so a web page can't reach the API through DNS rebinding. Since v2, binding off loopback needs `DAREDEVIL_API_TOKEN` (at least 32 characters) and every `/api/` route but health checks it (T4). | Bound to `0.0.0.0`, any Host is accepted; the token is the control. For more than a lab, put an authenticating reverse proxy in front. |
| Path traversal through the SPA route | Static files are resolved and checked to be inside `web/dist`. A test sends encoded `../` paths that the HTTP client can't normalise away. | None known. |

### Supply chain and secrets

- `uv.lock` and `web/package-lock.json` pin every dependency; CI installs with `--locked` and `npm ci`.
- No tenant IDs, workspace IDs or credentials in the repository. `.env` is gitignored, so a
  local env file can't be committed by accident (Daredevil doesn't read it; your shell does),
  and the example config carries `null`.
- Driver intelligence is metadata (hashes and names) only.
