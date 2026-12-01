from datetime import UTC, datetime, timedelta

from daredevil.models import TelemetryEvent
from daredevil.senses.tripwire import bursts, describe_ids, event_evidence, field

T0 = datetime(2026, 11, 9, 10, tzinfo=UTC)


def _ev(
    minutes: float, host: str = "A", event_id: int | None = 1, **fields: object
) -> TelemetryEvent:
    return TelemetryEvent(
        time=T0 + timedelta(minutes=minutes),
        host_id=host,
        table="Event",
        event_id=event_id,
        fields=fields,
    )


def test_field_returns_first_present_value() -> None:
    e = _ev(0, NewValue="", **{"New Value": "x"})
    assert field(e, "NewValue", "New Value") == "x"
    assert field(e, "Missing", default="d") == "d"
    assert field(_ev(0, Count=3), "Count") == "3"


def test_bursts_split_on_quiet_gaps_and_hosts() -> None:
    events = [_ev(0), _ev(5), _ev(30), _ev(1, host="B"), _ev(14)]
    groups = bursts(events, timedelta(minutes=10))
    assert [(g[0].host_id, len(g)) for g in groups] == [("A", 3), ("B", 1), ("A", 1)]


def test_event_evidence_and_describe() -> None:
    replayed = _ev(0, event_id=5001).model_copy(update={"replay": True, "channel": "c"})
    evidence = event_evidence(replayed)
    assert evidence["event_id"] == 5001
    assert evidence["replay"] is True
    assert evidence["channel"] == "c"
    no_id = TelemetryEvent(time=T0, host_id="A", table="DeviceRegistryEvents")
    assert "event_id" not in event_evidence(no_id)
    assert describe_ids([_ev(0, event_id=5007), _ev(0, event_id=5001), no_id]) == (
        "event 5001, 5007; DeviceRegistryEvents"
    )
