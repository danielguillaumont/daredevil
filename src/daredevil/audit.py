"""Tamper-evident, append-only JSON-lines logs (Kingpin runs, KQL sent to the workspace).

Each line carries ``prev`` (the previous line's ``hash``) and ``hash``: the SHA-256 of the
line's canonical JSON without ``hash``. Removing, reordering or editing any line breaks the
chain from that point, and ``verify`` names the first broken line. Lines written before
chaining existed (no ``hash``) are accepted only at the start of a file.

This is tamper *evidence*, not tamper *proof*: someone who can rewrite the whole file can
rebuild the chain. Forward the log to a SIEM, or pin the last hash somewhere else
(``daredevil audit verify`` prints it), to close that.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(record: dict[str, Any]) -> str:
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )


def line_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def last_hash(path: Path) -> str:
    """The hash to chain the next line to (``GENESIS`` for an empty or unchained file)."""
    if not path.is_file():
        return GENESIS
    last = ""
    with path.open("rb") as handle:
        for raw in handle:
            if raw.strip():
                last = raw.decode("utf-8")
    if not last:
        return GENESIS
    try:
        value = json.loads(last).get("hash")
    except (json.JSONDecodeError, AttributeError):
        return GENESIS
    return value if isinstance(value, str) else GENESIS


def chain(record: dict[str, Any], prev: str) -> dict[str, Any]:
    """``record`` with ``prev`` and ``hash`` set."""
    linked = {k: v for k, v in record.items() if k not in ("prev", "hash")}
    linked["prev"] = prev
    linked["hash"] = line_hash(linked)
    return linked


def append(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Chain ``record`` to the file's last line and append it. Returns the written record."""
    path.parent.mkdir(parents=True, exist_ok=True)
    linked = chain(record, last_hash(path))
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(canonical(linked) + "\n")
    return linked


@dataclass
class VerifyReport:
    path: Path
    lines: int = 0
    chained: int = 0
    legacy: int = 0
    head: str = GENESIS
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify(path: Path) -> VerifyReport:
    """Walk the chain and report the first break, if any."""
    report = VerifyReport(path)
    if not path.is_file():
        return report
    prev = GENESIS
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        report.lines += 1
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            report.problems.append(f"line {number}: not JSON ({exc.msg})")
            return report
        if not isinstance(record, dict):
            report.problems.append(f"line {number}: not a JSON object")
            return report
        if "hash" not in record:
            if report.chained:
                report.problems.append(f"line {number}: unchained line after the chain started")
                return report
            report.legacy += 1
            continue
        if record.get("prev") != prev:
            report.problems.append(
                f"line {number}: prev does not match the line before (a line was removed, "
                "reordered or inserted)"
            )
            return report
        if line_hash(record) != record["hash"]:
            report.problems.append(f"line {number}: content does not match its hash (edited)")
            return report
        prev = record["hash"]
        report.chained += 1
    report.head = prev
    return report


def current_operator() -> str:
    """Who is running Daredevil: DAREDEVIL_OPERATOR, else the OS user."""
    explicit = os.environ.get("DAREDEVIL_OPERATOR", "").strip()
    if explicit:
        return explicit
    try:
        return getpass.getuser()
    except (OSError, KeyError):  # no user database entry (containers)
        return "unknown"


class AuditedRunner:
    """Wraps a ``QueryRunner`` and logs every KQL statement before it is sent.

    The log holds the query text, its SHA-256, the time range and the operator, so "what did
    Daredevil read, and who asked" has an answer (threat model T3).
    """

    def __init__(self, inner: Any, log_path: Path, *, purpose: str = "hunt") -> None:
        self.inner = inner
        self.log_path = log_path
        self.purpose = purpose

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        append(
            self.log_path,
            {
                "ts": datetime.now(UTC).isoformat(),
                "event": "query",
                "purpose": self.purpose,
                "operator": current_operator(),
                "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest(),
                "query": query,
                "start": start.isoformat(),
                "end": end.isoformat(),
            },
        )
        rows: list[dict[str, Any]] = self.inner.run(query, start, end)
        return rows
