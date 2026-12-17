"""Host scoping for Verdict's ``run_kql`` tool, checked by a small KQL tokenizer.

v1 refused control commands with a regex but let the model read any host in the workspace.
A prompt-injected model could use that to read other hosts' telemetry (threat model T3).
Now a query must have this shape:

    <Table> | where <HostColumn> <op> "<case host>" [and ...] | <more read-only operators>

* one statement, one table: no ``let``, ``union``, ``join``, ``lookup``, ``find``,
  ``search``, ``materialize``, ``toscalar``, ``invoke``, ``fork``, ``facet``, ``evaluate``,
  ``externaldata``, cross-workspace ``workspace()``/``app()``/``database()`` or ``;``;
* the first operator is a ``where`` on a host column with ``==``, ``=~``, ``has`` or
  ``startswith`` against a string literal naming the case's host (short name or FQDN);
* that ``where`` has no ``or``, so nothing widens it.

Keywords inside string literals and comments are ignored, so ``where Name has "union"`` is
fine. Anything the checker can't read is refused: it fails closed.
"""

from __future__ import annotations

import re

HOST_COLUMNS = frozenset(
    {"computer", "devicename", "hostname", "host", "srchostname", "dvchostname", "workstation"}
)
BANNED = frozenset(
    {
        "let",
        "union",
        "join",
        "lookup",
        "find",
        "search",
        "materialize",
        "toscalar",
        "invoke",
        "fork",
        "facet",
        "evaluate",
        "externaldata",
        "external_table",
        "workspace",
        "app",
        "database",
        "cluster",
        "http_request",
        "http_request_post",
        "sql_request",
    }
)
OPS = ("==", "=~", "has", "startswith")
# Each character is either an escape pair or a plain non-backslash character, so the
# alternatives never overlap and matching stays linear (no catastrophic backtracking).
_STRING = re.compile(r"""@?(["'])(?:\\.|(?!\1)[^\\])*\1""")
_COMMENT = re.compile(r"//[^\n]*")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HEAD = re.compile(
    r"^\s*(?P<table>[A-Za-z_][A-Za-z0-9_]*)\s*\|\s*where\s+(?P<col>[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(?P<op>==|=~|has|startswith)\s*(?P<lit>\x00\d+\x00)",
    re.IGNORECASE,
)


class ScopeError(ValueError):
    """The query is not provably bound to the case's host."""


def _mask(query: str) -> tuple[str, list[str]]:
    """Replace comments with spaces and string literals with ``\\x00N\\x00`` placeholders."""
    literals: list[str] = []

    def keep(match: re.Match[str]) -> str:
        literals.append(match.group(0))
        return f"\x00{len(literals) - 1}\x00"

    without_comments = _COMMENT.sub(" ", query)
    return _STRING.sub(keep, without_comments), literals


def _literal_value(raw: str) -> str:
    body = raw[1:] if raw.startswith("@") else raw
    return body[1:-1]


def _names_host(value: str, host: str) -> bool:
    v, h = value.strip().upper(), host.strip().upper()
    return v == h or v.split(".")[0] == h


def check_host_scope(query: str, host: str) -> str:
    """Return ``query`` if it is bound to ``host``; raise ``ScopeError`` otherwise."""
    masked, literals = _mask(query)
    if ";" in masked:
        raise ScopeError("one statement only (no ';')")
    words = {w.lower() for w in _WORD.findall(masked)}
    banned = sorted(words & BANNED)
    if banned:
        raise ScopeError(f"not allowed in a scoped query: {', '.join(banned)}")
    head = _HEAD.match(masked)
    if head is None:
        raise ScopeError(
            'the query must start with: <Table> | where <host column> == "<case host>"'
        )
    if head.group("col").lower() not in HOST_COLUMNS:
        cols = ", ".join(sorted(HOST_COLUMNS))
        raise ScopeError(f"{head.group('col')} is not a host column (use one of: {cols})")
    index = int(head.group("lit").strip("\x00"))
    if not _names_host(_literal_value(literals[index]), host):
        raise ScopeError(f"the query must name the case host {host}")
    first_where = masked[head.end() :].split("|", 1)[0]
    if re.search(r"\bor\b", first_where, re.IGNORECASE):
        raise ScopeError("'or' in the host filter would widen it")
    return query
