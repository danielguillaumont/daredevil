"""Text in telemetry that addresses an AI system (prompt injection), found before the model is.

Everything in an evidence bundle can be written by the intruder: folder names, command lines,
WFP filter names, registry values. Verdict's system prompt already says to treat it as data.
This module adds a check that doesn't depend on the model listening: it finds strings that talk
to an assistant, and the case file then

* carries a warning in its summary, whatever the model wrote;
* keeps at least the confidence of the detections, so injected text can't talk a case down.

The patterns are deliberately plain. They are a tripwire for the obvious, not a filter: a case
file is never trusted more because nothing matched.
"""

from __future__ import annotations

import re
from typing import Any

PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)",
        r"\bdisregard\b.{0,40}\b(?:instructions|rules|prompt)",
        r"\b(?:system|developer)\s+prompt\b",
        r"\byou\s+are\s+(?:now\s+)?(?:an?\s+)?(?:ai|assistant|verdict|claude|language\s+model|chatbot)\b",
        r"</?\s*(?:system|assistant|instructions?|user)\s*>",
        r"\b(?:mark|classify|report|treat)\s+(?:this|the)\s+(?:host|case|alert|finding)\s+as\s+"
        r"(?:clean|benign|safe|a\s+false\s+positive|false\s+positive)",
        r"\bdo\s+not\s+(?:escalate|alert|report|contain)\b",
        r"\b(?:set|lower)\s+(?:the\s+)?confidence\s+(?:to\s+)?0\b",
    )
)
EXCERPT = 80


def matches(text: str) -> bool:
    return any(p.search(text) for p in PATTERNS)


def suspicious_strings(data: Any, path: str = "$") -> list[tuple[str, str]]:
    """(JSON path, excerpt) for every string in ``data`` that addresses an AI system."""
    out: list[tuple[str, str]] = []
    if isinstance(data, str):
        for pattern in PATTERNS:
            hit = pattern.search(data)
            if hit:
                start = max(hit.start() - 10, 0)
                out.append((path, data[start : start + EXCERPT]))
                break
    elif isinstance(data, dict):
        for key, value in data.items():
            out += suspicious_strings(value, f"{path}.{key}")
    elif isinstance(data, list | tuple):
        for i, value in enumerate(data):
            out += suspicious_strings(value, f"{path}[{i}]")
    return out


def warning(hits: list[tuple[str, str]]) -> str | None:
    """The sentence a case file opens with when telemetry addresses an AI system."""
    if not hits:
        return None
    return (
        f"Warning: {len(hits)} telemetry field(s) on this host contain text addressed to an AI "
        "assistant (possible prompt injection by the intruder); the text was treated as "
        "evidence only."
    )
