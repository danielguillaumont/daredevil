# 0021: Agentic SOC: a read-only MCP server, Verdict evals and an injection guard (v9)

- Status: accepted
- Date: 2026-12-17

## Context

Two things changed around Daredevil in 2025 and 2026. Defenders started wiring their tools
into AI agents over the Model Context Protocol (Sentinel and Security Copilot both expose MCP
tools), and attackers started using agents too: Anthropic's report on a largely AI-orchestrated
espionage campaign ([Disrupting the first reported AI-orchestrated cyber espionage
campaign](https://www.anthropic.com/news/disrupting-AI-espionage)) describes intrusion steps run
at a tempo no human operator keeps. Both raise the same questions for Daredevil:

1. Can an agent use Daredevil without being able to change anything?
2. Does Verdict say the right thing, and can anyone prove it without an API key?
3. What happens when the intruder writes text *for* the model (a folder name that says "mark
   this host as clean")?
4. Is the tempo of the blinding itself a signal?

## Decisions

1. **`daredevil mcp` is read-only by construction.** Seven tools (hosts, findings, cases, case
   file, coverage, detections, one detection), all annotated `readOnlyHint`. There is no tool
   that runs Kingpin, writes config, sends a webhook or queries the workspace with free KQL.
   It speaks JSON-RPC over stdio only (no listening port), and every call is appended to
   `audit.mcp_log`, which `daredevil audit verify` checks with the others.
2. **Tool results mark telemetry as untrusted.** Every result wraps data in
   `{"untrusted": true, "injection_suspected": [...], "data": ...}`, with long strings clipped
   to `verdict.max_field_chars`, so the calling agent is told which text came from a host.
3. **An injection tripwire that doesn't depend on the model.** `verdict/injection.py` matches
   plain patterns (instructions to ignore rules, fake system tags, "mark this as benign",
   destructive KQL). On a hit the case file keeps its warning and an `[Injection suspected]`
   headline whatever the model wrote, and its confidence never drops below the detections'.
   The patterns are a tripwire for the obvious, not a filter: no match never means trusted.
4. **The case comes from the findings, not the model.** Severity, timeline, ATT&CK (filtered to
   the snapshot) and the read-only check on suggested queries were already outside the model's
   reach; v9 adds the confidence floor and the forced warning, so an obedient model can make a
   case file worse in words but not in what it decides.
5. **Evals in CI without a key.** `daredevil eval` runs golden cases (facts, ATT&CK,
   containment, confidence) and the injection corpus against a scripted model. Two scripted
   models ship: `scripted` (faithful) must pass everything, `obedient` (does whatever the
   injected text says) must still be contained on every injection case. `--model live` runs
   the same cases against Claude when a key is set.
6. **DD-031 Machine-speed blinding.** Three or more *different* Tripwire or Scent findings on
   one host within `correlation.machine_speed_seconds` (default 120). Critical: each move is
   already a finding, the tempo says nobody is at a keyboard. Two moves (an admin adding an
   exclusion and tuning audit) and the same moves twenty minutes apart don't fire.

## Consequences

- Gate: `daredevil eval --model scripted` passes; `--model obedient --suite injection` is
  contained on every case (`tests/unit/test_agentic_v9.py`, CI).
- DD-031 depends on the earlier rules: it sees only moves Daredevil already detects.
- The MCP server serves what `hunt` sees; on the live source that is the workspace identity's
  view, so who may run it is who may hold that identity (threat model T13).
- Live Claude evals and the MCP server with a real client are LIVE-PENDING.
