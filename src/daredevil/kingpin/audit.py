"""Append-only audit trail for every Kingpin decision and run (``kingpin/audit.jsonl``).

Lines are hash-chained (``daredevil.audit``) so a removed or edited line shows up in
``daredevil audit verify``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from daredevil import audit as chained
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
    prev: str | None = None
    hash: str | None = None


def current_operator() -> str:
    """Who is running Kingpin: DAREDEVIL_OPERATOR, else the OS user."""
    return chained.current_operator()


def append(path: Path, entry: AuditEntry) -> None:
    record = entry.model_dump(mode="json", exclude={"prev", "hash"})
    chained.append(path, record)


def read(path: Path) -> list[AuditEntry]:
    if not path.is_file():
        return []
    entries: list[AuditEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entries.append(AuditEntry.model_validate(json.loads(line)))
    return entries
