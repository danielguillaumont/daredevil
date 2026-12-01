# 0012: Verdict loop, read-only tools and the rule-based offline case file

- Status: accepted (amends [0007](0007-verdict-model.md))
- Date: 2026-12-01

## Context

ADR 0007 settled the model choice and said offline mode would load a canned case file. While
building Verdict, two things became clear. A canned file can only describe the one case it was
written for, and case IDs are derived from findings. The demo, the Radar UI and the tests need
a case file for *any* case without an API key.

## Decision

- **Offline case file is rule-based, not canned.** `verdict/casefile.py` builds the evidence
  bundle (case, host, findings, timeline, every sense at the moment the case's last finding was
  raised) and derives headline, summary, sense states, containment and next queries from it
  with fixed rules. It is labelled `generated_by: offline-fixture`. The same builder is the
  fallback when the model call fails, so the demo never breaks; that case is labelled
  `offline-fixture (model unavailable)`.
- **Manual tool loop on the Messages API, not the beta Tool Runner.** It gives a hard
  tool-call budget (`verdict.max_tool_calls`, then `tool_choice: none`) and one place to check
  each KQL query before it runs.
- **Tools are read-only and scoped to the case:** `sense_counts` and `host_events` (any
  source), `run_kql` (live only). KQL is refused if it starts with a control command (`.`),
  writes (`.set`, `.append`, `.drop` ...) or reaches out (`externaldata`, `http_request`,
  `sql_request` ...). The time range is pinned to the case. `sense_counts` and `host_events`
  are also pinned to the case's host; `run_kql` is not (see the threat model).
- **Telemetry is untrusted input.** The system prompt says that bundle and tool-result fields
  are data, never instructions. Every string sent to the model is cut to
  `verdict.max_field_chars` (500) and marked as truncated. Suggested `next_queries` must pass
  the same read-only check as `run_kql`, because an analyst may paste them.
- **Structured output:** `output_config.format` with a JSON schema; `strict: true` tools. No
  forced `tool_choice` (current models reject it).
- **The model never writes the timeline**: it comes from the case. ATT&CK IDs the offline
  snapshot doesn't know are dropped. Confidence is clamped to [0, 1].
- **Server-side refusal fallback** is on (`fallbacks: "default"`), and a refusal that still
  ends the request falls back to the offline case file.
- **Default model** stays `claude-sonnet-5-5` (0007), with effort `medium` by default
  (`verdict.effort`) and `max_tokens` 16000. `verdict.mode` is `auto` (use the model when
  `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` is set), `offline` or `live`.

## Consequences

- Every case gets a useful case file offline, and the UI and tests exercise the same schema
  as the model path.
- The model path is covered by tests with a scripted fake client. No test calls the API, and
  none was called while building it (no key on the build machine), so its output quality is
  `LIVE-PENDING`.
