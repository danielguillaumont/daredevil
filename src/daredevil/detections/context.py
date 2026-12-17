"""What a detection's ``reference.py`` receives."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from daredevil.config import Settings
from daredevil.detections.registry import Detection
from daredevil.models import Finding, Severity
from daredevil.sources.base import TelemetrySource


@dataclass(frozen=True)
class DetectionContext:
    """Inputs for one detection run.

    ``start``/``end`` bound the hunt window: findings must start inside it. Engines may read
    earlier data from ``source`` for baselines (``history_start``). ``prior`` holds findings
    from detections that already ran in this hunt (Tripwire and Scent run before Heartbeat and
    Echolocation), so cross-sense logic can use them.
    """

    detection: Detection
    source: TelemetrySource
    settings: Settings
    start: datetime
    end: datetime
    prior: tuple[Finding, ...] = ()
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def history_start(self) -> datetime:
        """Start of the history baselines read: the week, or the 28-day reference (v6)."""
        cfg = self.settings.heartbeat
        return self.start - timedelta(days=max(cfg.baseline_days, cfg.long_horizon_days))

    def host_groups(self) -> dict[str, str]:
        """Host ID -> host group, for peer baselines ("default" hosts have no peers)."""
        from daredevil.detections.groups import assignments

        return assignments(self.source, self.settings)

    def finding(
        self,
        *,
        host_id: str,
        first_seen: datetime,
        last_seen: datetime | None = None,
        confidence: float,
        summary: str,
        evidence: Iterable[dict[str, Any]] = (),
        severity: Severity | None = None,
        senses_silent: Iterable[str] = (),
        senses_active: Iterable[str] = (),
        attack: Iterable[str] | None = None,
    ) -> Finding:
        """Build a Finding pre-filled from this detection's metadata."""
        d = self.detection
        return Finding(
            detection_id=d.id,
            title=d.name,
            host_id=host_id,
            severity=severity or d.severity,
            confidence=round(min(max(confidence, 0.0), 1.0), 3),
            family=d.family,
            module=d.module,
            attack=tuple(attack) if attack is not None else d.attack,
            first_seen=first_seen,
            last_seen=last_seen or first_seen,
            senses_silent=tuple(senses_silent),
            senses_active=tuple(senses_active),
            summary=summary,
            evidence=tuple(evidence),
        )
