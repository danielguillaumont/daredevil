# 0007: Verdict model is configurable, offline by default

- Status: accepted; offline behaviour amended by [0012](0012-verdict-loop.md)
- Date: 2026-12-01

## Context

Verdict turns a Case into a written case file using the Anthropic API with read-only query
tools. The project must run without an API key, and model IDs change over time.

## Decision

- The model comes from `verdict.model` in `daredevil.yaml` or `DAREDEVIL_VERDICT_MODEL`.
- The default is `claude-sonnet-5-5`, checked against the model list shipped in the installed
  `anthropic` SDK (2.15.0) when this was written.
- With no `ANTHROPIC_API_KEY`, or with `--offline`, Verdict loads a canned JSON case file
  fixture and marks it `generated_by: offline-fixture`.
- Verdict's tools are read-only queries. It recommends containment; it never executes it.
