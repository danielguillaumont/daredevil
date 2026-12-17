"""One watch run, the scheduler loop, and the offline replay of a fixture through it."""

from __future__ import annotations

import time as _time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog

from daredevil.config import Settings
from daredevil.detections.groups import run_grouped
from daredevil.detections.registry import Detection
from daredevil.models import SEVERITY_ORDER
from daredevil.sources.base import TelemetrySource
from daredevil.watch.incidents import Alert, Incident, reconcile
from daredevil.watch.outputs import Sink
from daredevil.watch.state import StateStore

log = structlog.get_logger(__name__)

EXIT_OK = 0
EXIT_ERRORS = 3
EXIT_OPEN = 4


@dataclass
class RunReport:
    now: datetime
    start: datetime
    findings: int = 0
    alerts: list[Alert] = field(default_factory=list)
    open_incidents: list[Incident] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    delivery_failures: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)

    def exit_code(self, fail_on: str) -> int:
        if self.errors or self.dropped:
            return EXIT_ERRORS
        if any(SEVERITY_ORDER[i.severity] >= SEVERITY_ORDER[fail_on] for i in self.open_incidents):
            return EXIT_OPEN
        return EXIT_OK


def hunt_start(settings: Settings, store: StateStore, now: datetime) -> datetime:
    """Look back ``lookback_hours``, or to the start of the oldest open incident (capped)."""
    w = settings.watch
    start = now - timedelta(hours=w.lookback_hours)
    floor = now - timedelta(days=w.max_lookback_days)
    window = timedelta(minutes=settings.heartbeat.window_minutes)
    for incident in store.incidents("open"):
        start = min(start, max(floor, incident.first_seen - window))
    return start


def heartbeat_due(store: StateStore, now: datetime, minutes: int) -> bool:
    last = store.get_meta("last_heartbeat")
    return last is None or now - datetime.fromisoformat(last) >= timedelta(minutes=minutes)


def deliver(store: StateStore, sinks: Sequence[Sink], max_attempts: int, report: RunReport) -> None:
    """Send everything pending for each sink, oldest first.

    On a failure the sink is skipped until the next run, so alerts arrive in order; an alert
    that has failed ``max_attempts`` times is dropped (and reported) so one bad alert can't
    block a sink forever.
    """
    for sink in sinks:
        for alert, _ in store.pending(sink.name):
            try:
                sink.send(alert)
            except Exception as exc:  # any transport error: keep it, try again next run
                line = f"{sink.name} {alert.alert_id}: {type(exc).__name__}: {exc}"
                report.delivery_failures.append(line)
                log.warning("delivery_failed", sink=sink.name, alert=alert.alert_id, error=str(exc))
                if store.failed(alert, sink.name, str(exc), max_attempts):
                    report.dropped.append(line)
                    continue
                break  # keep this sink's alerts in order: the rest wait for the next run
            store.delivered(alert, sink.name)


def run_once(
    settings: Settings,
    source: TelemetrySource,
    detections: Sequence[Detection],
    store: StateStore,
    sinks: Sequence[Sink],
    now: datetime,
) -> RunReport:
    w = settings.watch
    start = hunt_start(settings, store, now)
    report = RunReport(now=now, start=start)
    result = run_grouped(source, settings, detections, start, now)
    report.findings = len(result.findings)
    report.errors = dict(result.errors)
    changed, alerts = reconcile(
        store.recent_incidents(since=start),
        result.findings,
        now,
        join_minutes=settings.correlation.case_window_minutes,
        resolve_after_minutes=w.resolve_after_minutes,
        escalate_after_minutes=w.escalate_after_minutes,
        simulated=source.simulated,
    )
    store.save_incidents(changed)
    report.open_incidents = store.incidents("open")
    if heartbeat_due(store, now, w.heartbeat_minutes):
        alerts.append(
            Alert(
                kind="heartbeat",
                time=now,
                title="Daredevil watch heartbeat",
                summary=(
                    f"{len(report.open_incidents)} open incident(s); "
                    f"{len(result.detections_run)} detections ran; "
                    f"{len(report.errors)} error(s); {store.outbox_size()} alert(s) queued"
                ),
                simulated=source.simulated,
            )
        )
        store.set_meta("last_heartbeat", now.isoformat())
    report.alerts = alerts
    names = [s.name for s in sinks]
    for alert in alerts:
        store.enqueue(alert, names)
    deliver(store, sinks, w.max_delivery_attempts, report)
    store.record_run(
        now,
        {
            "now": now.isoformat(),
            "start": start.isoformat(),
            "source": source.name,
            "simulated": source.simulated,
            "findings": report.findings,
            "alerts": [a.alert_id for a in alerts],
            "open": [i.incident_id for i in report.open_incidents],
            "errors": report.errors,
            "delivery_failures": report.delivery_failures,
        },
    )
    return report


def replay(
    settings: Settings,
    source: TelemetrySource,
    detections: Sequence[Detection],
    store: StateStore,
    sinks: Sequence[Sink],
    *,
    start: datetime,
    end: datetime,
    step: timedelta,
    on_run: Callable[[RunReport], None] | None = None,
) -> list[RunReport]:
    """Run watch on a simulated clock from ``start`` to ``end`` (inclusive) every ``step``."""
    reports = []
    now = start
    while now <= end:
        report = run_once(settings, source, detections, store, sinks, now)
        reports.append(report)
        if on_run is not None:
            on_run(report)
        now += step
    return reports


def forever(
    settings: Settings,
    source: TelemetrySource,
    detections: Sequence[Detection],
    store: StateStore,
    sinks: Sequence[Sink],
    *,
    on_run: Callable[[RunReport], None] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    sleep: Callable[[float], None] = _time.sleep,
    max_runs: int | None = None,
) -> None:
    """The live loop: run, report, sleep until the next interval. Ctrl-C stops it."""
    interval = timedelta(minutes=settings.watch.interval_minutes)
    runs = 0
    while max_runs is None or runs < max_runs:
        began = clock()
        report = run_once(settings, source, detections, store, sinks, began)
        if on_run is not None:
            on_run(report)
        runs += 1
        if max_runs is not None and runs >= max_runs:
            break
        sleep(max(0.0, (began + interval - clock()).total_seconds()))
