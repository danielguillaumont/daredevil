# Demo script (3 minutes)

The interview demo follows [BUILD_PLAN §11](../BUILD_PLAN.md#11-demo-story-daredevil-demo-and-live).
There are two ways to run it:

- **Offline** (any laptop, no Azure): `uv run daredevil demo` in a terminal, then the Radar
  view. Everything is a fixture replay and says so: **SIMULATED — fixture replay, not lab
  evidence**. Say that out loud too.
- **Live** (the Hyper-V lab with Sentinel): the same beats with a real Kingpin run. This is
  `⏳ LAB-PENDING` until the lab exists; see the end of this page.

## Setup (before the call)

```bash
uv sync
cd web && npm ci && npm run build && cd ..
uv run daredevil serve            # http://127.0.0.1:8000, demo fixture, keep this running
```

In a second terminal, keep `uv run daredevil demo --pace 2` ready. Open the browser at
`http://127.0.0.1:8000/?play=0&t=12:45`. That URL is paused at the calm moment; pressing ▶
replays the day from there.

## The script

| Time | Show | Say |
|---|---|---|
| 0:00 | README headline | "Attackers don't fight EDR any more, they blind it: kill it, cut it off the network, feed it a lie, or erase what it wrote. The console then shows a quiet, healthy-looking device. Daredevil treats that silence as the signal." |
| 0:20 | Radar view at 12:45: three hosts, all rings green | "Each node is a host. The ring is six independent senses: EDR, Windows event log, Sysmon, network, DNS, identity. Green means each one is at its own baseline for that time of the week." |
| 0:40 | Press ▶. At 13:00 the laptop WIN11-LAB-01 greys out | "That laptop just closed its lid. Every sense went quiet *together*, so it's asleep, and nothing fires. That's the false positive every 'agent stopped reporting' rule drowns in." |
| 1:00 | 14:02: a DD-003 mark appears on the timeline | "Now Kingpin, the lab emulation, adds WFP block filters for the Defender processes on LAB-02. This is what EDRSilencer does. The sensor keeps running, but it can't phone home. Tripwire catches the filter being added: Security event 5447." |
| 1:20 | 14:45: LAB-02 pulses red, its EDR segment is red, the rest is green | "Two full 15-minute windows later, Echolocation confirms it: the EDR is silent while the event log, Sysmon, firewall, DNS and identity all still see the host working. Same silence as the laptop, opposite meaning. That's DD-001, critical." |
| 1:50 | Click **Open case**: the Verdict case file | "Verdict writes the case file: timeline, which senses disagreed, ATT&CK T1685, and containment. Note the containment: isolate at the network layer and revoke the identity's sessions, *not* MDE device isolation, because the agent can't hear the command. Verdict only recommends: its tools are read-only." |
| 2:20 | Terminal: the end of `daredevil demo`, or [`docs/scorecard.md`](scorecard.md) | "Every detection is proved by a reversible lab emulation. The lab scorecard is built only from real run evidence, and today it honestly says 0 of 13 run: the lab isn't built yet. The 13 of 13 is fixture replay, and it's labelled SIMULATED." |
| 2:40 | [`detections/DD-001-blinded-host/`](../detections/DD-001-blinded-host/) | "Each detection ships as Sentinel KQL, Sigma where it fits, a Python reference implementation tested against true and false positive scenarios, and its Kingpin test. Questions?" |

## Likely questions

- **"What if the attacker blinds every sense?"** Network, DNS and identity come from
  infrastructure, not the host. See [threat model E1](threat-model.md#1-evasion-attacking-the-detections).
- **"What about selective blinding?"** That's the main known gap (E3): Daredevil detects
  absence, not a sensor that drops only the malicious events.
- **"Why 30 minutes?"** Two 15-minute windows keep reboots quiet. Tripwire covers the short
  attacks (E2).
- **"Why is the AI not in charge?"** The telemetry is attacker-controlled, so the model gets
  read-only tools, the timeline is never taken from it, and nothing it says is executed
  ([ADR 0012](decisions/0012-verdict-loop.md)).

## Live version (⏳ LAB-PENDING)

```bash
uv run daredevil kingpin run KP-SILENCE-WFP --host WIN11-LAB-02   # guard, checkpoint, emulate, poll Sentinel, revert, restore
uv run daredevil serve                                            # with DAREDEVIL_WORKSPACE_ID set: live Radar
uv run daredevil verdict <case-id>
uv run daredevil kingpin scorecard
```

The Sentinel rule frequency is 15 minutes, so the live run needs DD-003 to show up within one
rule cycle. To fit in 3 minutes, start the Kingpin run before the call and open the Radar view
once the alert lands.
