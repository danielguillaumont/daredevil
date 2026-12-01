"""Append-only audit trail for every Kingpin decision and run (``kingpin/audit.jsonl``)."""

from __future__ import annotations

import getpass
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from daredevil.models import EvidenceRecord

AuditEvent = Literal["refused", "authorized", "started", "completed", "failed", "replayed"]


class AuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event: AuditEvent
    operator: str
    host: str
    technique_id: str
    run_id: str | None = None
    detail: str = ""
    evidence: EvidenceRecord | None = None


def current_operator() -> str:
    """Who is running Kingpin: DAREDEVIL_OPERATOR, else the OS user."""
    explicit = os.environ.get("DAREDEVIL_OPERATOR", "").strip()
    if explicit:
        return explicit
    try:
        return getpass.getuser()
    except (OSError, KeyError):  # no user database entry (containers)
        return "unknown"


def append(path: Path, entry: AuditEntry) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(entry.model_dump_json() + "\n")


def read(path: Path) -> list[AuditEntry]:
    if not path.is_file():
        return []
    entries: list[AuditEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entries.append(AuditEntry.model_validate(json.loads(line)))
    return entries
