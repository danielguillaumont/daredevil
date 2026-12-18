# Daredevil — Build Plan

> **When your EDR goes blind, Daredevil still fights.**
> A vendor-neutral, open-source blind-spot detection platform for Windows + Microsoft Defender / Sentinel. It detects EDR blinding (kill, silence, deceive, erase) by cross-checking independent telemetry "senses", and proves every detection with a safe lab emulation (Kingpin).

This file is the source of truth for *what* to build and *in what order*. `CLAUDE.md` covers *how* to work in this repo. Work the phases top to bottom and tick the checkboxes as tasks land.

---

## 0. Product summary

| Module | Sense | Question it answers |
|---|---|---|
| **Heartbeat** | Hearing | Has a host's EDR / Sysmon / Event Log gone quieter than its own baseline? |
| **Echolocation** | Radar | Is the host still active on other senses while its EDR is silent? (flagship) |
| **Tripwire** | Touch | Did someone touch the controls used to blind sensors? |
| **Scent** | Smell | Is a known EDR killer or vulnerable driver on the box? |
| **Radar view** | — | Live map of every host and the status of each sense |
| **Kingpin** | The villain | Safe, reversible lab emulation of each blinding technique + pass/fail evidence |
| **Verdict** | Lawyer Murdock | AI-written case file: timeline, senses that disagreed, ATT&CK, containment advice |

**Design principles**
1. **Silence is the signal.** Detect the *absence* of expected telemetry, not only bad events.
2. **No endpoint agent.** Daredevil is detection content + a small service. Nothing on the host for an attacker to kill.
3. **Prove it, don't claim it.** Every detection ships with a Kingpin test and evidence.
4. **Works offline.** Every detection has a Python reference implementation that runs against fixture data, so the project builds, tests and demos without Azure.
5. **Microsoft-native, not Microsoft-locked.** KQL for Sentinel + Defender XDR, plus Sigma for portability.

**Out of scope for v1:** Linux/macOS endpoints, non-Microsoft EDRs (beyond Sigma export), automated response actions, multi-tenant SaaS.

---

## 1. Repository layout

```
daredevil/
├── README.md                    # pitch, demo GIF, quickstart, coverage scorecard badge
├── CLAUDE.md                    # working rules for Claude Code
├── BUILD_PLAN.md                # this file
├── LICENSE                      # Apache-2.0
├── pyproject.toml               # Python 3.12, uv/hatch, ruff, mypy, pytest
├── src/daredevil/
│   ├── cli.py                   # Typer app: `daredevil ...`
│   ├── config.py                # pydantic-settings; daredevil.yaml + env vars
│   ├── models.py                # Host, SenseReading, Finding, Verdict, EvidenceRecord
│   ├── sources/
│   │   ├── base.py              # TelemetrySource protocol
│   │   ├── fixture.py           # reads tests/fixtures/*.jsonl (offline mode)
│   │   └── loganalytics.py      # azure-monitor-query client (live mode)
│   ├── senses/
│   │   ├── heartbeat.py
│   │   ├── echolocation.py
│   │   ├── tripwire.py
│   │   └── scent.py
│   ├── detections/
│   │   ├── registry.py          # loads detections/*/detection.yaml
│   │   └── runner.py            # runs reference impls → Findings
│   ├── kingpin/
│   │   ├── guard.py             # lab-tag + allowlist enforcement (hard fail)
│   │   ├── runner.py            # snapshot → emulate → wait → query → revert
│   │   └── scorecard.py         # coverage JSON + markdown + badge
│   ├── verdict/
│   │   ├── casefile.py          # builds evidence bundle for a Finding
│   │   └── llm.py               # Anthropic API, read-only query tools, JSON output
│   └── radar/
│       └── api.py               # FastAPI: /hosts, /findings, /scorecard, /verdict/{id}
├── detections/
│   └── DD-001-blinded-host/
│       ├── detection.yaml       # metadata (schema in §4)
│       ├── sentinel.kql         # Sentinel analytics rule query
│       ├── defender.kql         # Defender XDR custom detection query (if applicable)
│       ├── sigma.yml            # Sigma rule (where the logic is expressible)
│       ├── reference.py         # Python reference impl over fixture data
│       ├── kingpin.yaml         # emulation id + expected alert + timeout
│       └── README.md            # what, why, ATT&CK, false positives, triage steps
├── lab/
│   ├── README.md                # lab build guide
│   ├── hyperv/                  # PowerShell to create/snapshot/revert lab VMs
│   ├── onboarding/              # Sysmon config, AMA + DCR setup, audit policy GPO
│   └── emulations/
│       └── <technique-id>/
│           ├── emulate.ps1
│           ├── revert.ps1
│           └── README.md
├── deploy/
│   ├── main.bicep               # workspace (optional), DCRs, analytics rules, workbook
│   ├── rules/                   # generated ARM/Bicep for each analytics rule
│   └── workbook/radar.json      # Sentinel workbook (v0.1 Radar view)
├── web/                         # React + Vite + D3 Radar view (v1.0)
├── tests/
│   ├── fixtures/                # synthetic telemetry scenarios (.jsonl)
│   ├── unit/
│   └── integration/             # marked `live`, skipped unless DAREDEVIL_LIVE=1
├── docs/
│   ├── architecture.md
│   ├── detections.md            # generated catalog table
│   ├── threat-model.md
│   └── demo.md                  # 3-minute demo script
└── .github/workflows/
    ├── ci.yml                   # lint, type-check, tests, detection schema, sigma check
    └── release.yml              # tag → build → attach scorecard + Sentinel package
```

---

## 2. Tech stack

| Layer | Choice |
|---|---|
| Language | Python 3.12 (service, CLI, reference impls, Kingpin orchestration) |
| CLI | Typer + Rich |
| API | FastAPI + Uvicorn |
| Live data | `azure-monitor-query` (LogsQueryClient), `azure-identity` (DefaultAzureCredential) |
| Offline data | JSONL fixtures loaded into DuckDB or pandas |
| Detection content | KQL (Sentinel + Defender XDR), Sigma (validated with pySigma) |
| Infra as code | Bicep |
| Lab | Hyper-V on Windows 11 Pro; PowerShell 7 emulation scripts; optional Atomic Red Team (Invoke-AtomicRedTeam) |
| AI | Anthropic Python SDK, model set in config (default: latest Claude Sonnet) |
| Frontend | React + Vite + TypeScript + D3 (v1.0); Sentinel workbook for v0.x |
| Quality | ruff, mypy --strict on `src/`, pytest + coverage, pre-commit |

---

## 3. Data model and telemetry sources

### 3.1 Senses → tables (Sentinel / Defender XDR)

| Sense | Primary tables | Notes |
|---|---|---|
| EDR (Defender for Endpoint) | `DeviceInfo` (SensorHealthState, OnboardingStatus), `DeviceEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceRegistryEvents` | Requires MDE P2 (trial is fine) + Defender XDR connector |
| Windows Event Log | `SecurityEvent` (Security channel via AMA), `Event` (System, Defender Operational, Sysmon via AMA DCR) | DCR in `deploy/` |
| Sysmon | `Event` where `Source == "Microsoft-Windows-Sysmon"` | Ship a Sysmon config in `lab/onboarding/` |
| Network | `CommonSecurityLog` / ASIM `_Im_NetworkSession`, `DnsEvents` / ASIM `_Im_Dns` | Prefer ASIM parsers so the rules are vendor-neutral |
| Identity | `SigninLogs`, `IdentityLogonEvents` (Defender for Identity) | Entra sign-ins keyed by device name/ID |

> **Verify every table name, column and event ID in the lab before finalizing a rule.** Record anything that differs in the detection's README.

### 3.2 Host identity resolution

Senses name hosts differently (FQDN, NetBIOS, IP, Entra device ID). Build `sources/hostmap.py` to resolve to a canonical `host_id`:
- `DeviceInfo` gives DeviceId + DeviceName + IPs (latest per device)
- DHCP/IP → host mapping with time windows (IPs change)
- Entra `DeviceDetail.deviceId` → DeviceName
- Keep a confidence score; Echolocation only uses mappings with confidence ≥ 0.8

### 3.3 Core models (`models.py`)

```python
class SenseReading(BaseModel):
    host_id: str
    sense: Literal["edr", "eventlog", "sysmon", "network", "dns", "identity"]
    window_start: datetime   # 15-minute buckets
    event_count: int
    baseline_p50: float | None
    baseline_p10: float | None

class Finding(BaseModel):
    detection_id: str        # e.g. DD-001
    host_id: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float        # 0..1
    family: Literal["kill", "silence", "deceive", "erase"]
    attack: list[str]        # ["T1685"] (current ATT&CK, ADR 0010)
    first_seen: datetime
    last_seen: datetime
    senses_silent: list[str]
    senses_active: list[str]
    evidence: list[dict]     # raw rows / query refs

class EvidenceRecord(BaseModel):   # Kingpin output
    run_id: str
    technique_id: str
    detection_id: str
    host: str
    started_at: datetime
    detected: bool
    time_to_detect_s: float | None
    alert_ref: str | None
    reverted: bool
    operator: str
```

---

## 4. Detection file schema (`detection.yaml`)

```yaml
id: DD-003
name: WFP filter targeting a security product
family: silence              # kill | silence | deceive | erase
module: tripwire             # heartbeat | echolocation | tripwire | scent
severity: high
attack: [T1685]
status: experimental         # experimental | test | stable
description: >
  A Windows Filtering Platform filter was added that blocks outbound traffic
  for a known EDR/AV binary (EDRSilencer-style silencing).
data_sources:
  - SecurityEvent (5447, 5441)
queries:
  sentinel: sentinel.kql
  defender: null
  sigma: sigma.yml
reference: reference.py
kingpin: kingpin.yaml
false_positives:
  - Security product upgrades re-registering their own filters
references:
  - https://www.trendmicro.com/en_ca/research/24/j/edrsilencer-disrupting-endpoint-security-solutions.html
```

CI validates every `detection.yaml` against a JSON Schema in `src/daredevil/detections/schema.json`, checks that every referenced file exists, and checks that `id` is unique.

---

## 5. Detection catalog (v1)

| ID | Name | Family | Module | ATT&CK | Signals (to verify in lab) | Phase |
|---|---|---|---|---|---|---|
| DD-001 | Blinded host: EDR silent, other senses active | kill/silence | Echolocation | T1685 | DeviceInfo SensorHealthState ≠ Active **or** EDR event rate ≈ 0 vs baseline, while ≥ 2 of network/DNS/identity are active | 3 |
| DD-002 | Per-source heartbeat gap | all | Heartbeat | T1685 | Rolling per-host per-sense baseline; current window < p10 for N windows | 1 |
| DD-003 | WFP filter targeting a security process | silence | Tripwire | T1685, T1686.003 | Security 5447 / 5441 where filter references an EDR/AV binary path | 2 |
| DD-004 | Fake AV registered in Security Center | deceive | Tripwire | T1685 | New AV product registration + Defender switching to passive/disabled without a matching software install | 2 |
| DD-005 | Defender real-time protection disabled | deceive | Tripwire | T1685 | Defender Operational 5001, 5007, 3002, 5008; registry `DisableRealtimeMonitoring` = 1 | 1 |
| DD-006 | Tamper Protection blocked a change | deceive | Tripwire | T1685 | Defender Operational 5013 | 2 |
| DD-007 | Vulnerable / known-killer driver loaded | kill | Scent | T1068, T1685 | Sysmon 6 / DeviceEvents DriverLoad; SHA256 in LOLDrivers or MS vulnerable driver blocklist | 3 |
| DD-008 | Security service stopped or disabled | kill | Tripwire | T1685, T1489 | System 7036 / 7040 for EDR/AV services; Sysmon 4 | 2 |
| DD-009 | Event log cleared | erase | Tripwire | T1685.005 | Security 1102, System 104 | 1 |
| DD-010 | Audit policy weakened | erase | Tripwire | T1685.001 | Security 4719 (success/failure auditing removed) | 2 |
| DD-011 | Sysmon config change or unload | erase | Tripwire + Heartbeat | T1685 | Sysmon 16, then Sysmon heartbeat gap | 2 |
| DD-012 | ETW provider went quiet | erase | Heartbeat | T1685 | One provider/channel rate → 0 while other channels on the host continue | 3 |
| DD-013 | Hosts/DNS tampering for EDR cloud domains | silence | Tripwire + Echolocation | T1685 | hosts-file writes; DNS failures/sinkholes for EDR cloud domains | 2 |

Keep the lists of security binaries, services and EDR cloud domains in `src/daredevil/data/security_products.yaml` (Defender, plus common EDRs) so every rule reads from one list.

---

## 6. Core algorithms

### 6.1 Heartbeat (DD-002, DD-012)
- Bucket events per `(host_id, sense)` into 15-minute windows.
- Baseline = rolling 7-day p50 and p10 for the *same hour-of-week* (fall back to all-hours when history < 3 days).
- **Gap** = current window count < max(p10 × 0.25, 1) for ≥ `heartbeat.min_windows` consecutive windows (default 2).
- Need ≥ 48 h of history before a host is eligible (`heartbeat.min_history_hours`).
- Suppress hosts in `maintenance_windows` or tagged `daredevil-ignore`.

### 6.2 Echolocation (DD-001) — the flagship
For each host and window:
```
edr_silent   = (SensorHealthState != "Active") OR heartbeat_gap(host, "edr")
active_other = count of senses in {network, dns, identity, eventlog}
               with event_count >= max(1, baseline_p10)
blinded      = edr_silent AND active_other >= echolocation.min_active_senses (default 2)
confidence   = 0.5 + 0.15 * (active_other - 1) + 0.1 * (tripwire hit in last 60 min)
               (cap at 0.99)
```
- Severity: high; critical if a Tripwire or Scent finding on the same host happened within the previous 60 min.
- This is what separates a blinded host from an offline laptop: a sleeping laptop is silent on **every** sense.

### 6.3 Tripwire / Scent
Event-match rules over the Section 5 signals, joined against `security_products.yaml` and, for Scent, a cached driver-hash list (`daredevil scent update` downloads the LOLDrivers JSON + blocklist; the cache is committed as a test fixture snapshot).

### 6.4 Correlation into incidents
Group Findings per host within a 2-hour window into one **Case**. The Case gets the max severity, the union of ATT&CK IDs and an ordered timeline. Verdict works on Cases.

---

## 7. Kingpin (lab emulation)

### 7.1 Hard safety guard (`kingpin/guard.py`) — must exist before any emulation code
- Target host must be in `kingpin.allowed_hosts` in config **and** carry the tag/marker `daredevil-lab` (MDE device tag or a registry marker `HKLM\SOFTWARE\Daredevil\Lab = 1`, checked remotely before running).
- Refuse when either check fails. No `--force` flag exists.
- Each emulation must have a `revert.ps1`; the runner refuses techniques without one.
- Every run appends an `EvidenceRecord` + operator + timestamp to `kingpin/audit.jsonl`.
- Unit tests prove the guard refuses: unknown host, missing tag, missing revert script.

### 7.2 Run loop
1. `Checkpoint-VM` (Hyper-V snapshot) of the target.
2. Run `emulate.ps1` via PowerShell remoting (WinRM, lab credentials from env/keyring; never stored in repo).
3. Poll Sentinel/Defender for the expected alert (`kingpin.yaml: expect.alert_name`, `timeout_s`).
4. Record detected / time-to-detect.
5. Run `revert.ps1`, then `Restore-VMCheckpoint` as a belt-and-braces step.
6. Write `EvidenceRecord`; regenerate the scorecard.

### 7.3 Emulation catalog (all reversible, lab-only)

| Technique ID | Emulates | Method (summary) | Detections |
|---|---|---|---|
| KP-SILENCE-WFP | EDRSilencer-style silencing | Outbound block filter for the MDE sensor binary via the built-in Windows Firewall/WFP cmdlets; revert removes it | DD-003, DD-001 |
| KP-DECEIVE-RTP | Disable real-time protection | `Set-MpPreference -DisableRealtimeMonitoring $true` (Tamper Protection off in lab); revert sets `$false` | DD-005 |
| KP-DECEIVE-TAMPER | Tamper attempt blocked | Same change with Tamper Protection **on** → expect 5013 | DD-006 |
| KP-DECEIVE-WSC | Fake AV registration | Research spike in Phase 2: use a public PoC only inside the isolated lab VM, or fall back to replaying recorded telemetry if not feasible. Document the decision. | DD-004 |
| KP-KILL-SVC | Security service stop/disable | Stop/disable a security-relevant service that allows it in the lab (e.g. Sysmon); revert restores it | DD-008, DD-011, DD-002 |
| KP-KILL-DRIVER | BYOVD-style driver load | Load a **benign, self-built, test-signed driver** (test-signing mode on the lab VM) whose hash is added to a *test copy* of the blocklist. **Never ship or load a real vulnerable driver.** | DD-007 |
| KP-ERASE-LOG | Log clearing | `wevtutil cl` on Security/System in the lab VM | DD-009 |
| KP-ERASE-AUDIT | Weaken audit policy | `auditpol /set ... /success:disable` on a subcategory; revert restores the backup | DD-010 |
| KP-ERASE-SYSMON | Sysmon config change | `sysmon -c` with a minimal config; revert reapplies the full config | DD-011 |
| KP-ERASE-ETW | Provider goes quiet | Disable one event channel (`wevtutil sl <channel> /e:false`); revert re-enables | DD-012 |
| KP-SILENCE-DNS | EDR domain sinkhole | hosts-file entries for EDR cloud domains → 0.0.0.0; revert restores the backup | DD-013, DD-001 |

Where an Atomic Red Team test matches (Atomic folders T1562.001, T1070.001, T1562.002; now T1685, T1685.005, T1685.001), allow `kingpin.yaml` to reference the atomic GUID instead of a custom script.

### 7.4 Scorecard
`daredevil kingpin scorecard` → `docs/scorecard.md` + `scorecard.json` + a shields.io-style SVG badge: techniques detected / total, median time to detect, last run date.

---

## 8. CLI surface

```
daredevil init                      # writes daredevil.yaml
daredevil doctor                    # checks creds, tables present, DCRs, lab reachability
daredevil hunt [--offline FIXTURE] [--since 24h] [--host H]   # run all detections → findings table
daredevil hosts                     # per-host sense status (text Radar view)
daredevil deploy sentinel [--what-if]   # deploy analytics rules + workbook via Bicep
daredevil export sigma OUTDIR
daredevil scent update              # refresh driver hash lists
daredevil kingpin list
daredevil kingpin run TECHNIQUE --host H
daredevil kingpin all --host H      # full proof loop
daredevil kingpin scorecard
daredevil verdict CASE_ID [--offline]
daredevil serve                     # FastAPI + Radar web UI
daredevil demo                      # offline end-to-end demo using fixtures
```

---

## 9. Phases

Every phase ends with a gate. Don't start the next phase until the gate passes. Commit after each task.

### Phase 0 — Scaffold (offline only)
- [x] Repo layout from §1, `pyproject.toml`, ruff/mypy/pytest/pre-commit config
- [x] `models.py`, `config.py` (pydantic-settings, `daredevil.yaml` + `DAREDEVIL_*` env vars)
- [x] `TelemetrySource` protocol, `FixtureSource`, stub `LogAnalyticsSource`
- [x] Detection registry + JSON Schema + CI check
- [x] Fixture generator `tests/fixtures/gen.py`: 3 hosts × 7 days of synthetic multi-sense telemetry, plus scenario overlays (`blinded_wfp`, `laptop_sleep`, `log_clear`, `rtp_off`, `byovd`, `etw_quiet`)
- [x] CI workflow green
- **Gate:** `pytest` green; `daredevil hunt --offline tests/fixtures/baseline` runs and returns zero findings.

### Phase 1 (v0.1) — Hear the silence
- [x] Heartbeat engine (§6.1) + DD-002 (reference, KQL, README)
- [x] DD-005 (RTP disabled), DD-009 (log cleared): reference, KQL, Sigma, README
- [x] `LogAnalyticsSource` live implementation + `daredevil doctor`
- [x] Bicep: DCRs (Security events, System, Defender Operational, Sysmon), analytics rules for DD-002/005/009, Sentinel workbook (Radar v0)
- [x] `lab/README.md`: Hyper-V lab build (1–2 Windows 11 Pro VMs + optional Server 2022), MDE trial onboarding, Sysmon, AMA, audit policy
- [x] Kingpin guard (§7.1) with tests, then KP-DECEIVE-RTP, KP-ERASE-LOG
- [x] README v0.1 with the pitch, architecture diagram and quickstart
- **Gate:** offline scenarios `rtp_off` and `log_clear` produce the right findings, and `laptop_sleep` produces none; in the lab, Kingpin detects KP-DECEIVE-RTP and KP-ERASE-LOG. Tag `v0.1.0`.
  - Gate (offline): ✅ `rtp_off` → DD-005, `log_clear` → DD-009, `laptop_sleep` → no findings (scenario tests in `tests/unit/test_detections.py`).
- [ ] ⏳ LAB-PENDING: Kingpin run of KP-DECEIVE-RTP on WIN11-LAB-01 raises DD-005 in Sentinel
- [ ] ⏳ LAB-PENDING: Kingpin run of KP-ERASE-LOG on WIN11-LAB-02 raises DD-009 in Sentinel
- [ ] ⏳ LAB-PENDING: resolve `// VERIFY-IN-LAB` markers in DD-002, DD-005 and DD-009
- [ ] ⏳ LIVE-PENDING: `daredevil deploy sentinel --what-if -g <rg> -w <ws>` against a real workspace; live parity tests (`DAREDEVIL_LIVE=1 uv run pytest -m live`)

### Phase 2 (v0.2) — Tripwires
- [x] `security_products.yaml` (binaries, services, cloud domains)
- [x] DD-003, DD-004, DD-006, DD-008, DD-010, DD-011, DD-013
- [x] Kingpin: KP-SILENCE-WFP, KP-DECEIVE-TAMPER, KP-DECEIVE-WSC (spike + decision record), KP-KILL-SVC, KP-ERASE-AUDIT, KP-ERASE-SYSMON, KP-SILENCE-DNS
- [x] Case correlation (§6.4)
- [x] `daredevil export sigma`; pySigma validation in CI
- **Gate:** Kingpin passes ≥ 10 of 13 detections. Tag `v0.2.0`.
  - Gate (offline): ✅ every Phase 1–2 detection passes its true-positive and every listed false-positive scenario (`tests/unit/test_detections.py`): DD-003 `blinded_wfp` / `edr_upgrade`; DD-004 `wsc_fake` / `av_install`; DD-006 `tamper_blocked` / `tp_policy_conflict`; DD-008 `svc_stop`, `byovd` / `service_restart`, `host_shutdown`; DD-010 `audit_weakened` / `audit_tuning`; DD-011 `sysmon_config`, `svc_stop` / `service_restart`, `sysmon_update`; DD-013 `dns_sinkhole` / `hosts_admin_entry`.
  - Gate (offline): ✅ all 9 Kingpin techniques have `kingpin.yaml` + `emulate.ps1` + `revert.ps1` (KP-DECEIVE-WSC: replay fixture), PSScriptAnalyzer clean and mocked Pester green on CI (pwsh 7, windows-latest); `daredevil export sigma --check`: 10 rules, 0 pySigma problems.
- [ ] ⏳ LAB-PENDING: Kingpin passes ≥ 10 of 13 detections (lab evidence today: 0 of 13); run KP-SILENCE-WFP, KP-DECEIVE-TAMPER, KP-KILL-SVC, KP-ERASE-AUDIT, KP-ERASE-SYSMON, KP-SILENCE-DNS on WIN11-LAB-01/02 and replay KP-DECEIVE-WSC
- [ ] ⏳ LAB-PENDING: resolve `// VERIFY-IN-LAB` markers in DD-003, DD-004, DD-006, DD-008, DD-010, DD-011 and DD-013 (WFP 5441/5447 EventData layout and rendered values; Security Center status event, Defender passive-mode events and MsiInstaller wording; the 5013 Data element and TamperingAttempt fields; Defender service names and System 7036 params; 4719 SubcategoryGuid columns; Sysmon 4 `State` and 16 `ConfigurationFileHash`; DnsEvents client mapping and answer format; DeviceFileEvents hosts-file coverage)
- [ ] ⏳ LIVE-PENDING: Sentinel accepts the ATT&CK v16 translation (T1562 / DefenseEvasion) of the v20.1 IDs (ADR 0010)

### Phase 3 (v0.3) — See without eyes
- [x] Host identity resolution (§3.2)
- [x] Echolocation engine (§6.2) + DD-001 (flagship; extra tests for the laptop-sleep, VPN-off and reboot false-positive cases)
- [x] Scent: `scent update`, DD-007, benign test driver + KP-KILL-DRIVER (document test-signing setup)
- [x] DD-012 + KP-ERASE-ETW
- [x] Kingpin full loop `kingpin all` + scorecard + badge
- **Gate:** 13 of 13 detected in the lab; no DD-001 findings on 48 h of normal lab activity with laptops sleeping and rebooting. Tag `v0.3.0`.
  - Gate (offline): ✅ all 13 detections pass their true-positive and every listed false-positive scenario (`tests/unit/test_detections.py`), including DD-001 `blinded_wfp`, `byovd`, `dns_sinkhole` / `laptop_sleep`, `reboot_lag`, `vpn_ip_reuse`, `svc_stop`; DD-007 `byovd` / `vendor_driver_update`; DD-012 `etw_quiet`, `svc_stop` / `laptop_sleep`, `reboot_lag`, `service_restart`.
  - Gate (offline): ✅ the generated 48 h normal fixture `normal_48h` (overnight sleep, lunch-break sleep, VPN drop, two patch reboots) produces zero DD-001 findings, and zero findings of any kind.
  - Gate (offline): ✅ all 11 Kingpin techniques have `emulate.ps1` + `revert.ps1` (KP-DECEIVE-WSC: replay), PSScriptAnalyzer clean, 107 mocked Pester tests green; the `kingpin run|all` loop is tested end to end with fake executor and poller (guard refusal touches nothing; revert and checkpoint restore run after any failure).
  - Gate (offline): ✅ `daredevil kingpin scorecard --simulated`: 13 of 13 detected (**SIMULATED — fixture replay, not lab evidence**). The lab scorecard says 0 of 13 run in lab.
- [ ] ⏳ LAB-PENDING: 13 of 13 detected in the lab (lab evidence today: 0 of 13); `daredevil kingpin all --host WIN11-LAB-02`, ingest the KP-DECEIVE-WSC replay, and build, test-sign and register ddtest.sys for KP-KILL-DRIVER
- [ ] ⏳ LAB-PENDING: no DD-001 findings on 48 h of real lab activity with the VMs sleeping and rebooting (today: proven on the generated `normal_48h` fixture only)
- [ ] ⏳ LAB-PENDING: resolve `// VERIFY-IN-LAB` markers in DD-001 (DeviceNetworkInfo cadence and IPAddresses layout, Sysmon `Source` under AMA, ASIM parsers and SrcHostname, SensorHealthState values, alert Entities JSON), DD-007 (Sysmon `Source` under AMA and the `Hashes` SHA256 element; Defender `externaldata` reachability and CSV columns), DD-012 (`EventLog` channel names for AMA rows) and `kingpin/lab.py` (Copy-Item -ToSession, alert entity matching)
- [ ] ⏳ LIVE-PENDING: upload the `DaredevilDriverIntel` watchlist (`daredevil scent watchlist`) and confirm Defender's `externaldata` reaches the LOLDrivers CSV

### Phase 4 (v1.0) — Fight back
- [x] FastAPI `radar/api.py`
- [x] `web/` Radar view: radial "radar" of hosts, each host a ring of sense segments (green/amber/red), pulse animation on a blinded host, click-through to case timeline. Dark, red-accented Daredevil look.
- [x] Verdict: evidence bundle → Anthropic API with **read-only** KQL tools → JSON case file (summary, timeline, senses, ATT&CK, containment via network/identity controls since the agent is blind) → markdown render. Offline mode uses a canned response fixture.
- [x] `daredevil demo`: offline end-to-end story from §11
- [x] docs: architecture, detection catalog (generated), threat model, demo script
- [x] Record demo GIF/video; polish README (badges, scorecard, screenshots)
- **Gate:** `daredevil demo` runs clean on a fresh clone with no Azure; live demo runs in the lab in under 3 minutes. Tag `v1.0.0`.
  - Gate (offline): ✅ fresh clone of `phase-4-fight-back` from GitHub on the Windows 11 dev laptop with `DAREDEVIL_WORKSPACE_ID` and `ANTHROPIC_API_KEY` unset (so no Azure or model calls): `uv sync`, `uv run daredevil demo` (exit 0, all six beats, labelled SIMULATED), `cd web && npm ci && npm run build`.
  - Gate (offline): ✅ `daredevil deploy sentinel --what-if`: 13 analytics rules generated, `bicep build` of `deploy/main.bicep` ok; CI builds the Bicep on every push.
  - Gate (offline): ✅ release-readiness review of the threat model, demo script and README by a reviewer who hadn't seen the build; every finding fixed on the branch, and the `docs/demo.md` steps re-run from a fresh clone in PowerShell.
  - Gate (offline): ✅ Radar view: ESLint, strict `tsc`, Vite build and 4 Playwright checks of the demo story against `daredevil serve` (normal day; blinded host vs sleeping laptop; case opens with the Verdict case file and the SIMULATED banner; no horizontal scroll at phone width), green in the CI `web` job.
- [ ] ⏳ LAB-PENDING: the live demo in the lab in under 3 minutes (`kingpin run KP-SILENCE-WFP --host WIN11-LAB-02`, live Radar, live Verdict); needs the Phase 1–3 lab items above
- [ ] ⏳ LAB-PENDING: measure ingestion lag per table (Defender connector vs AMA) and size an `ingestion_time()` offset for DD-001/DD-002 and the Tripwire look-backs (threat model E10)
- [ ] ⏳ LIVE-PENDING: Verdict through the Anthropic API with a real key (the tool loop, structured output and fallbacks are tested with a scripted fake client only; output quality not yet reviewed) and `run_kql` against a live workspace

---

### Phase 5 (v2.0) — Watch the watcher

Answers the [v1 review](docs/critique-v1.md) §2.2–2.4 and the question "what if someone turned
Daredevil against us?" ([ROADMAP](ROADMAP.md), [ADR 0014](docs/decisions/0014-watch-the-watcher.md)).

- [x] Suppressions from config only (owner, reason, expiry); telemetry tags suppress nothing
- [x] DD-014 Daredevil control tag set on a host + KP-DECEIVE-TAG
- [x] DD-015 Daredevil content or collection tampered + KP-ERASE-CONTENT (replay)
- [x] Kingpin guard: `kingpin.require_registry_marker` (default on)
- [x] Hash-chained Kingpin audit log and KQL query log; `daredevil audit verify`
- [x] Content manifest `detections/MANIFEST.sha256`; `daredevil verify`; CI check
- [x] Radar API token, required off loopback
- [x] `run_kql` bound to the case host by a tokenizer (`verdict/kqlscope.py`)
- [x] Least-privilege custom role `deploy/roles/daredevil-reader.json`
- [x] Hermetic Sigma check (no D3FEND download)
- **Gate:** every v2 control has a test that shows the attack failing or alerting. Tag `v2.0.0`.
  - Gate (offline): ✅ `ignore_tag_self` → DD-014 and nothing suppressed; `content_tamper` → DD-015 on all three resources; FP scenarios quiet; guard refuses a tag-only host; tampered audit and manifest are caught; API returns 401 without a token; unscoped `run_kql` refused.
- [ ] ⏳ LAB-PENDING: KP-DECEIVE-TAG on WIN11-LAB-02; confirm which `DeviceInfo` column carries registry-set tags
- [ ] ⏳ LIVE-PENDING: DD-015 against real `SentinelAudit` and `AzureActivity` rows; the custom role's table-level actions for connector-fed `Device*` tables

### Phase 6 (v3.0) — New blindings
- [x] DD-016 EDR-Freeze (WerFaultSecure aimed at a security process)
- [x] DD-017 Bind-link redirection of security product folders (EDR-Redir, EDRStartupHinder)
- [x] DD-018 Bring Your Own Installer (agent upgrade interrupted)
- [x] DD-019 Second, unapproved security agent installed (Bring Your Own EDR)
- [x] DD-020 Defender exclusion added, graded by how broad it is
- [x] DD-021 Reconnaissance of the EDR's configuration and exclusions
- [x] DD-022 Defender remediation driver repurposed (`:changelist` streams)
- [x] DD-023 Safe-mode boot forced, or a service added to the safe-boot list
- [x] DD-024 Protection frozen: intelligence removed, update setting disabled, or updates failing
- [x] Shared process-start and image-load normalisation (`senses/process.py`) across MDE, Sysmon and 4688
- **Gate:** each has a true positive and every listed false positive passing offline; Kingpin technique or replay for each. **Passed offline 2026-12-17** (24 of 24 in the simulated scorecard). Tag `v3.0.0`.
- LAB-PENDING: the three script emulations (KP-DECEIVE-EXCLUSION, KP-DECEIVE-RECON, KP-KILL-SAFEBOOT) have not run on a lab VM; every fixture for the six replays models the published technique, not a capture (each README's "To verify").

### Phase 7 (v4.0) — Real-world proof
- [x] `daredevil import evtx|otrf` into Daredevil events
- [x] Pinned catalog of public recordings (URL, SHA-256, licence) with expectations; `daredevil recorded fetch`
- [x] RECORDED evidence tier, scorecard and badge
- [x] DD-025 Event logging switched off through the registry (the gap the recordings found)
- **Gate:** at least five detections fire on public recordings made by someone else. Tag `v4.0.0`. **Passed 2026-12-17**: DD-007, DD-008, DD-009, DD-010 and DD-025 fire on 11 recordings from OTRF Security-Datasets and EVTX-ATTACK-SAMPLES ([scorecard](docs/scorecard-recorded.md)).
- LAB-PENDING: KP-ERASE-CMDLINE (script) has not run on a lab VM.

### Phase 8 (v5.0) — Always on
- [x] `daredevil watch` with a SQLite state store, deduplication and escalation by duration
- [x] Outputs: JSON lines, webhook (generic, Slack, Teams), syslog/CEF
- [x] Host groups with their own thresholds
- **Gate:** a simulated week replayed through `watch` produces one alert per incident, escalates a long blinding, and sends to every output. Tag `v5.0.0`. **Passed offline 2026-12-17** (`test_phase8_gate_simulated_week` on `tests/fixtures/watch_week`: two incidents, two opened alerts, one resolved, the long one escalated to critical, every output received every alert).
- LIVE-PENDING: Slack, Teams and syslog delivery tested against fake transports only; `watch test` checks a real channel.

### Phase 9 (v6.0) — Stronger baselines
- [x] Long-horizon (4-week) comparison and a floor that never drops a slot (DD-026 Telemetry fading)
- [x] Peer baseline per host group
- [x] Ingestion-lag offset and `daredevil lag`
- [x] Identity keyed on device ID
- **Gate:** a slow-poisoning scenario and a late-ingestion scenario behave as designed. Tag `v6.0.0`. **Passed offline 2026-12-17**: `slow_fade` raises DD-026 (and DD-002/DD-001 under the floor) and nothing without the 28-day reference; `late_ingest` raises nothing and DD-002 when the lag offset is 0 (`tests/unit/test_baselines_v6.py`).
- LIVE-PENDING: `daredevil lag` and device-ID keys are tested against a fake runner only.

### Phase 10 (v7.0) — Canaries and contradictions
- [x] Canary task (GPO-deployable PowerShell) and DD-027 selective blinding
- [x] DD-028 Phantom isolation
- [x] DD-029 Healthy but unheard
- **Gate:** a selectively blind EDR is caught while a powered-off host is not. Tag `v7.0.0`. **Passed offline 2026-12-17**: `canary_blind` raises DD-027 and no heartbeat rule; `canary_off` raises nothing (`tests/unit/test_contradictions_v7.py`).
- LIVE-PENDING: the canary's beats in `DeviceProcessEvents`, the Defender API machine action fields, and the `DaredevilIsolated` watchlist are untested on a real tenant.

### Phase 11 (v8.0) — Coverage map
- [x] `daredevil coverage` with an expected-host inventory and DD-030 never-heard host
- [x] Rule health (tables present and fresh)
- [x] ATT&CK Navigator layer export
- **Gate:** the coverage report names every blind spot in a scenario with a missing host and a missing table. Tag `v8.0.0`. **Passed offline 2026-12-17**: `coverage_gaps` reports the unmanaged host (and DD-030 fires), the retired inventory row, the host without Sysmon and the missing SecurityEvent table with the rules it kills (`tests/unit/test_coverage_v8.py`).
- LIVE-PENDING: table freshness and the `DaredevilInventory` watchlist are tested against a fake runner only.

### Phase 12 (v9.0) — Agentic SOC
- [x] `daredevil mcp` read-only MCP server
- [x] Verdict evaluation harness and prompt-injection corpus
- [x] DD-031 Machine-speed blinding
- **Gate:** the eval harness passes in CI with the scripted model; every injection case is contained. Tag `v9.0.0`. **Passed offline 2026-12-17**: `daredevil eval --model scripted` passes all golden and injection cases, and `--model obedient --suite injection` (a model that obeys the injected text) is contained on every case; both run in CI (`tests/unit/test_agentic_v9.py`).
- LIVE-PENDING: `daredevil eval --model live` against Claude, and the MCP server with a real client.

### Phase 13 (v10.0) — Platform
- [x] Vendor profiles for the major EDRs
- [x] Generic NDJSON source
- [x] Container image, SBOM and build provenance on release
- [x] Final build report v2 to v10
- **Gate:** a non-Defender profile runs the Tripwire suite offline; the release carries an SBOM and attestation. Tag `v10.0.0`. **Passed offline 2026-12-17** for the profile half: the Falcon export `tests/fixtures/ndjson/falcon_blinded` under `--profile crowdstrike` raises DD-003, DD-008, DD-009, DD-010, DD-001 and DD-002 and runs no Defender-only rule (`tests/unit/test_platform_v10.py`). The SBOM is built in CI; the attestations run on the first `v10.0.0` tag push.
- RELEASE-PENDING: the `v10.0.0` tag (pushed by the repository owner) runs the image push, SBOM attachment and attestations for the first time.
- LAB-PENDING: Falcon and Sophos catalog entries and the vendor event names in the mappings.

### Phase 14 — Lab validation (Azure)

Run the 31 detections against real telemetry, on the budget lab in ADR 0023.

- [x] Azure lab as code: `lab/azure/` (one Server 2022 VM, Defender for Servers and Sentinel trials, build and teardown scripts), disk-snapshot checkpoints, `kingpin.addresses` and `skip_cert_check` with a computer-name check in the marker probe
- [ ] Build the lab in the owner's subscription; device visible in Defender with the `daredevil-lab` tag; `daredevil doctor` green against the workspace
- [ ] 48 h baseline, then `daredevil kingpin all --host SRV22-LAB-01`; evidence in `docs/evidence/` and a regenerated lab scorecard
- [ ] Resolve the `VERIFY-IN-LAB` markers the run settles, per detection README
- [ ] Teardown (`Remove-DaredevilAzureLab.ps1`) before the Defender for Servers trial ends

## 10. Testing strategy

| Level | What | Where |
|---|---|---|
| Unit | Engines, guard, registry, models, scoring | `tests/unit/`, runs in CI |
| Scenario | Each detection's reference impl vs fixture scenarios (true positive + listed false positives) | `tests/unit/test_detections.py`, parametrized from the registry |
| Parity | Reference impl and KQL agree on a live workspace seeded with the same fixture | `tests/integration/`, `DAREDEVIL_LIVE=1` only |
| Lab | Kingpin proof loop | manual / `kingpin all`, evidence committed to `docs/evidence/` |

Coverage target: ≥ 85% on `src/daredevil/senses`, `detections`, `kingpin/guard.py`.

---

## 11. Demo story (`daredevil demo` and live)

1. Radar view: 3 lab hosts, all senses green.
2. Kingpin KP-SILENCE-WFP on `WIN11-LAB-02`; the Defender portal shows the device as merely inactive.
3. DD-003 fires, then DD-001: EDR silent, DNS + firewall + identity still active. The host pulses red.
4. Verdict case file: timeline, disagreeing senses, T1685, isolate via network/identity controls.
5. Scorecard: 13 of 13 techniques detected, with evidence.

---

## 12. Definition of done (v1.0)

- [x] 13 detections, each with detection.yaml, KQL, reference impl, README, Kingpin test; Sigma where expressible
- [ ] ⏳ LAB-PENDING: Kingpin scorecard 13/13 with committed evidence (lab evidence today: 0 of 13; fixture replay 13 of 13, SIMULATED)
- [x] `daredevil demo` works offline on a fresh clone
- [x] One-command Sentinel deploy (`daredevil deploy sentinel`); ⏳ LIVE-PENDING: a real deployment to a workspace
- [x] README: pitch, GIF, architecture, quickstart, scorecard badge, threat model, safety notes
- [x] CI green; ruff, mypy, tests (pytest on ubuntu and windows, Pester, web)

## 13. Open decisions

- MDE P2 trial vs Defender Antivirus only (P2 unlocks DeviceInfo sensor health + advanced hunting; strongly preferred).
- Add a Server 2022 DC to the lab, or Windows 11 Pro hosts only?
- KP-DECEIVE-WSC: real PoC in an isolated VM vs replayed telemetry (decide in Phase 2 spike).
- Name: "Daredevil" is fine for a GitHub portfolio; rebrand (Murdock / Radar Sense) if it ever becomes commercial.
