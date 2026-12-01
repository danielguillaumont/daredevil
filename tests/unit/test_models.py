from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from daredevil.models import Finding, SenseReading

T0 = datetime(2026, 11, 8, 12, 0, tzinfo=UTC)


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = {
        "detection_id": "DD-005",
        "title": "Defender real-time protection disabled",
        "host_id": "WIN11-LAB-02",
        "severity": "high",
        "confidence": 0.9,
        "family": "deceive",
        "module": "tripwire",
        "attack": ("T1562.001",),
        "first_seen": T0,
        "last_seen": T0,
    }
    base.update(kw)
    return Finding.model_validate(base)


def test_finding_id_is_stable_and_distinct() -> None:
    a, b = _finding(), _finding()
    assert a.finding_id == b.finding_id
    assert a.finding_id.startswith("F-")
    assert _finding(host_id="WIN11-LAB-01").finding_id != a.finding_id
    assert "finding_id" in a.model_dump()


def test_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        _finding(confidence=1.5)


def test_reading_rejects_unknown_sense_and_negative_count() -> None:
    with pytest.raises(ValidationError):
        SenseReading(host_id="h", sense="smell", window_start=T0, event_count=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SenseReading(host_id="h", sense="edr", window_start=T0, event_count=-1)


def test_models_are_frozen() -> None:
    reading = SenseReading(host_id="h", sense="edr", window_start=T0, event_count=1)
    with pytest.raises(ValidationError):
        reading.event_count = 2  # type: ignore[misc]
