# Demo script (3 minutes)

The interview demo follows [BUILD_PLAN §11](../BUILD_PLAN.md#11-demo-story-daredevil-demo-and-live).
There are two ways to run it:

- **Offline** (any Windows laptop, no Azure, no API key): the Radar view and
  `daredevil demo`. Everything is a fixture replay and says so: **SIMULATED — fixture replay,
  not lab evidence**. Say that out loud too.
- **Live** (a lab with Sentinel): the same beats with a real Kingpin run. This exact story is
  still `⏳ LAB-PENDING`; see the end of this page.

Every command below is PowerShell (Windows PowerShell 5.1 or PowerShell 7). You need
[uv](https://docs.astral.sh/uv/), Node.js 20 or later and git. `npm.cmd` is spelled out
because a fresh Windows install blocks `npm.ps1` under the default execution policy.

## Setup (the day before)

```powershell
git clone https://github.com/danielguillaumont/daredevil.git
Set-Location daredevil
uv sync
npm.cmd --prefix web ci
npm.cmd --prefix web run build
```

## Setup (10 minutes before the call)

**Terminal 1** runs the Radar API and UI on the bundled demo day. Keep it open.

```powershell
$env:DAREDEVIL_VERDICT__MODE = 'offline'   # never call a model mid-demo, even if a key is set
uv run daredevil serve --offline tests/fixtures/demo
```

**Terminal 2** is the fallback, and it checks the story end to end. The run should end with
the scorecard beat and no `demo broken` line.

```powershell
$env:DAREDEVIL_VERDICT__MODE = 'offline'
uv run daredevil demo
```

Then open one browser tab per beat. Each URL is paused (`play=0`) at a time of the demo day
(`t=HH:MM`, UTC) with a host selected. The first load builds the replay, which takes a few
seconds, so do it now and not on the call.

```powershell
Start-Process 'http://127.0.0.1:8000/?play=0&t=12:45'
Start-Process 'http://127.0.0.1:8000/?play=0&t=13:00&host=WIN11-LAB-01'
Start-Process 'http://127.0.0.1:8000/?play=0&t=14:15&host=WIN11-LAB-02'
Start-Process 'http://127.0.0.1:8000/?play=0&t=14:45&host=WIN11-LAB-02'
```

Also keep the README and [`docs/scorecard.md`](scorecard.md) open on GitHub.

## The script

Switch tabs rather than pressing ▶: playback moves 15 minutes every 0.3 seconds, which is too
fast to talk over. To step by hand, click the timeline (that pauses it) and use ← and →.

| Time | Show | Say |
|---|---|---|
| 0:00 | README headline | "Attackers don't fight EDR any more, they blind it: kill it, cut it off the network, feed it a lie, or erase what it wrote. The console then shows a quiet, healthy-looking device. Daredevil treats that silence as the signal." |
| 0:20 | Tab 1 (12:45): three hosts, all rings green, the SIMULATED badge top right | "This is a replayed demo day, labelled SIMULATED: fixture data, not lab evidence. Each node is a host. The ring is six independent senses: EDR, Windows event log, Sysmon, network, DNS and identity. Green means each one is at its own baseline for that time of the week." |
| 0:40 | Tab 2 (13:00): WIN11-LAB-01 greyed out, its panel says asleep | "That laptop just closed its lid. Every sense went quiet *together*, so it's asleep, and nothing fires. That's the false positive every 'agent stopped reporting' rule drowns in." |
| 1:00 | Tab 3 (14:15): DD-003 at 14:02 in the Detections list, LAB-02 on alert | "This is a replay of what Kingpin's KP-SILENCE-WFP emulation does to LAB-02: it adds WFP block filters for the Defender processes, the way EDRSilencer does. The sensor keeps running but can't phone home. Tripwire catches the filter being added: Security event 5447." |
| 1:20 | Tab 4 (14:45): LAB-02 pulses red, only its EDR segment is red | "Two full 15-minute windows later, Echolocation confirms it: the EDR is silent while the event log, Sysmon, network, DNS and identity all still see the host working. Same silence as the laptop, opposite meaning. That's DD-001, critical." |
| 1:50 | Tab 4: click **Open case**, the Verdict case file | "Verdict writes the case file: the timeline, which senses disagreed, ATT&CK T1685, and containment. Look at the containment: isolate at the network layer and revoke the identity's sessions, *not* MDE device isolation, because the agent can't hear the command. Verdict only recommends; its tools are read-only. This one is the rule-based builder; with an API key, a model writes it under the same limits." |
| 2:20 | `docs/scorecard.md` on GitHub | "Every detection has a reversible lab emulation written for it, with a revert script. Five of 31 are verified so far: the emulation ran on an Azure VM and the alert arrived in Sentinel, typically in about ten minutes. The other 26 are tested offline and still waiting for the lab, DD-001 included. The 31 of 31 you saw is fixture replay, and it's labelled SIMULATED everywhere." |
| 2:40 | [`detections/DD-001-blinded-host/`](../detections/DD-001-blinded-host/) on GitHub | "Each detection ships as Sentinel KQL, Sigma where the logic fits, a Python reference implementation tested against true- and false-positive scenarios, and its Kingpin emulation. Questions?" |

## If the UI fails (30-second fallback)

The browser shows "Could not reach the Radar API", a blank page or a 404. Don't debug it on
the call. Switch to Terminal 2 and run:

```powershell
uv run daredevil demo --pace 2
```

**Say:** "The web view sits on the same API, so here's the same story in the terminal:
the radar, the laptop asleep, the WFP filter, DD-001, the case file and the scorecard."
That takes about 15 seconds. If there's time left, `uv run daredevil verdict --demo` prints
the full case file.

## Likely questions

**"Why not just alert on `SensorHealthState`?"**
The service works it out from the sensor's own check-ins, so a sensor that's been cut off
from the cloud can't say it's unhealthy: the service only notices that it's gone quiet, and
how fast the state flips is something to measure in the lab. A sleeping laptop looks the same. DD-001 already uses `SensorHealthState`
as one input. What it adds is corroboration from senses the attacker on the host doesn't
control: network, DNS and identity.

**"How do you avoid false positives on sleeping laptops?"**
Asleep means *every* sense goes quiet together, so nothing fires. DD-001 needs the EDR
silent while at least two other senses stay at their own baseline for that time of the week,
for two consecutive 15-minute windows. Slots that are too sparse to judge are skipped, and
network rows only count when the IP-to-host mapping is at least 80% confident. That's tested
on the `laptop_sleep`, `reboot_lag`, `vpn_ip_reuse` and `normal_48h` fixtures. A 48-hour run
in the real lab is still pending.

**"What's real here and what's simulated?"**
Real: the code, the KQL, the Sigma rules (validated with pySigma), the tests, the Kingpin
guard, and five detections (DD-006, DD-009, DD-010, DD-020, DD-021) whose emulation ran on an
Azure VM and whose alert arrived in Sentinel. Simulated: all the telemetry in this demo
(generated fixtures) and the 31 of 31. Not done yet: the other 26 detections haven't been
verified in the lab, and Verdict has never called a real model.

**Also:**

- **"What if the attacker blinds every sense?"** Network, DNS and identity come from
  infrastructure, not the host. See [threat model E1](threat-model.md#1-evasion-attacking-the-detections).
- **"What about selective blinding?"** That's the main known gap (E3): Daredevil detects
  absence, not a sensor that drops only the malicious events.
- **"Why 30 minutes?"** Two 15-minute windows keep reboots quiet. Tripwire covers the short
  attacks (E2).
- **"Why isn't the AI in charge?"** The telemetry is attacker-controlled, so the model gets
  read-only tools, the timeline is never taken from it, and nothing it says is executed
  ([ADR 0012](decisions/0012-verdict-loop.md), [threat model](threat-model.md#verdict-ai-case-file)).

## Live version (⏳ LAB-PENDING)

In the lab, with the analytics rules deployed and enabled (rules are created disabled unless
you pass `--enable-rules`):

```powershell
uv run daredevil deploy sentinel -g your-resource-group -w your-workspace --enable-rules
$env:DAREDEVIL_WORKSPACE_ID = 'your-log-analytics-workspace-guid'
uv run daredevil kingpin run KP-SILENCE-WFP --host WIN11-LAB-02   # guard, checkpoint, emulate, poll Sentinel, revert, restore
uv run daredevil serve                                            # live Radar
uv run daredevil verdict                                          # the most severe case
uv run daredevil kingpin scorecard
```

DD-003 runs every 5 minutes, so its alert lands within about 5 to 10 minutes. DD-001 runs
every 15 minutes and needs two blinded windows, so it takes up to an hour (the Kingpin
timeout is 3600 seconds). Start the run at least an hour before the call and open the Radar
view once the DD-001 alert is in.
