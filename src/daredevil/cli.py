"""Daredevil command-line interface."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
import yaml
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from daredevil import __version__
from daredevil.config import Settings, detections_dir, load_settings, project_root, resolve_path
from daredevil.correlate import correlate
from daredevil.detections.groups import run_grouped
from daredevil.detections.registry import load_detections, validate_directory
from daredevil.detections.runner import HuntResult, hunt_window, run_detections
from daredevil.models import SEVERITY_ORDER, Case
from daredevil.sources import open_source

if TYPE_CHECKING:
    from daredevil.coverage.report import CoverageReport
    from daredevil.kingpin.guard import MarkerProbe
    from daredevil.kingpin.runner import Runner
    from daredevil.models import EvidenceRecord
    from daredevil.sources.base import TelemetrySource
    from daredevil.watch.loop import RunReport
    from daredevil.watch.outputs import Sink
    from daredevil.watch.state import StateStore


def _ensure_utf8_output() -> None:
    """Legacy Windows consoles default to cp1252; make Rich output survive arrows and dashes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(ValueError, OSError):
                reconfigure(encoding="utf-8", errors="replace")


_ensure_utf8_output()

app = typer.Typer(
    name="daredevil",
    help="Detect EDR blinding by treating silence as a signal.",
    no_args_is_help=True,
    add_completion=False,
)
detections_app = typer.Typer(help="Inspect and validate detection content.", no_args_is_help=True)
app.add_typer(detections_app, name="detections")
deploy_app = typer.Typer(help="Deploy detection content.", no_args_is_help=True)
app.add_typer(deploy_app, name="deploy")
kingpin_app = typer.Typer(
    help="Kingpin: safe, reversible lab emulations (lab hosts only).", no_args_is_help=True
)
app.add_typer(kingpin_app, name="kingpin")
export_app = typer.Typer(help="Export detection content for other tools.", no_args_is_help=True)
app.add_typer(export_app, name="export")
scent_app = typer.Typer(
    help="Scent: driver intelligence (LOLDrivers, MS blocklist).", no_args_is_help=True
)
app.add_typer(scent_app, name="scent")
audit_app = typer.Typer(
    help="Tamper-evident logs: Kingpin runs and the KQL Daredevil sends.", no_args_is_help=True
)
app.add_typer(audit_app, name="audit")
recorded_app = typer.Typer(
    help="Public recordings by other people: pinned, downloaded on demand, hunted offline.",
    no_args_is_help=True,
)
app.add_typer(recorded_app, name="recorded")
watch_app = typer.Typer(
    help="Watch: hunt on a schedule, keep incidents, alert once per incident.",
    no_args_is_help=True,
)
app.add_typer(watch_app, name="watch")

console = Console()
err_console = Console(stderr=True)

SEVERITY_STYLE = {"low": "cyan", "medium": "yellow", "high": "red", "critical": "bold white on red"}
SIMULATED_LABEL = "SIMULATED — fixture replay, not lab evidence"

OfflineOpt = Annotated[
    Path | None,
    typer.Option(
        "--offline", help="Fixture dir or NDJSON SIEM export to read instead of a live workspace."
    ),
]


def parse_duration(text: str) -> timedelta:
    """Parse ``90m``, ``24h``, ``7d`` (or a bare number of hours)."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([mhd]?)\s*", text)
    if not match:
        raise typer.BadParameter(f"invalid duration {text!r}; use e.g. 90m, 24h, 7d")
    value, unit = float(match.group(1)), match.group(2) or "h"
    unit_name = {"m": "minutes", "h": "hours", "d": "days"}[unit]
    return timedelta(**{unit_name: value})


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"daredevil {__version__}")
        raise typer.Exit


class _LazyStderr:
    """Resolve sys.stderr per write so a swapped stream (tests, CliRunner) never goes stale."""

    def write(self, text: str) -> int:
        return sys.stderr.write(text)

    def flush(self) -> None:
        sys.stderr.flush()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Daredevil: when your EDR goes blind, Daredevil still fights."""
    # Logs go to stderr so --json output (and the MCP stdio channel) stays clean.
    import structlog

    structlog.configure(
        logger_factory=structlog.PrintLoggerFactory(file=_LazyStderr()),  # type: ignore[arg-type]
        cache_logger_on_first_use=False,
    )


@app.command()
def init(
    path: Annotated[Path, typer.Option(help="Where to write the config.")] = Path("daredevil.yaml"),
    overwrite: Annotated[bool, typer.Option(help="Replace an existing file.")] = False,
) -> None:
    """Write a starter daredevil.yaml."""
    if path.exists() and not overwrite:
        console.print(f"[yellow]{path} already exists[/] (use --overwrite to replace it)")
        raise typer.Exit(1)
    example = project_root() / "daredevil.example.yaml"
    if example.is_file():
        text = example.read_text(encoding="utf-8")
    else:
        text = yaml.safe_dump(Settings().model_dump(mode="json"), sort_keys=False)
    path.write_text(text, encoding="utf-8")
    console.print(f"[green]wrote[/] {path}")


DOCTOR_STYLE = {"ok": "green", "warn": "yellow", "fail": "red", "skip": "dim"}


@app.command()
def verify(
    write: Annotated[
        bool, typer.Option("--write", help="Rewrite the manifest from the current content.")
    ] = False,
) -> None:
    """Check detection content against detections/MANIFEST.sha256 (a changed rule shows)."""
    from daredevil import integrity

    settings = load_settings()
    if write:
        console.print(f"wrote {integrity.write(settings)}")
        return
    report = integrity.check(settings)
    if report.missing_manifest:
        err_console.print("[red]no manifest[/]: run `daredevil verify --write` and commit it")
        raise typer.Exit(1)
    for label, paths in (
        ("changed", report.changed),
        ("not in manifest", report.added),
        ("missing", report.removed),
    ):
        for path in paths:
            err_console.print(f"[red]{label}[/] {path}")
    if not report.ok:
        raise typer.Exit(1)
    console.print("[green]content matches the manifest[/]")


@audit_app.command("verify")
def audit_verify(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="Logs to check. Default: the Kingpin, query and MCP logs."),
    ] = None,
) -> None:
    """Walk each log's hash chain and report the first removed or edited line."""
    from daredevil import audit
    from daredevil.config import resolve_path

    settings = load_settings()
    targets = paths or [
        resolve_path(settings.kingpin.audit_log, "kingpin/audit.jsonl"),
        resolve_path(settings.audit.query_log, "audit/queries.jsonl"),
        resolve_path(settings.audit.mcp_log, "audit/mcp.jsonl"),
    ]
    broken = False
    for path in targets:
        report = audit.verify(path)
        if not path.is_file():
            console.print(f"[dim]{path}: no log yet[/]")
        elif report.ok:
            console.print(
                f"[green]{path}: chain intact[/] ({report.chained} chained, "
                f"{report.legacy} legacy line(s)); head {report.head[:16]}"
            )
        else:
            broken = True
            for problem in report.problems:
                err_console.print(f"[red]{path}: {problem}[/]")
    if broken:
        raise typer.Exit(1)


@app.command()
def doctor(offline: OfflineOpt = None) -> None:
    """Check config, detections, fixtures, live workspace tables/DCRs and lab reachability."""
    from daredevil.doctor import run_doctor

    checks = run_doctor(load_settings(), offline)
    table = Table(title="daredevil doctor")
    for col in ("Check", "Status", "Detail"):
        table.add_column(col, overflow="fold")
    for check in checks:
        style = DOCTOR_STYLE[check.status]
        table.add_row(check.name, f"[{style}]{check.status}[/]", check.detail)
    console.print(table)
    if any(c.status == "fail" for c in checks):
        raise typer.Exit(1)


@deploy_app.command("sentinel")
def deploy_sentinel(
    what_if: Annotated[
        bool, typer.Option("--what-if", help="Validate and preview; never deploys.")
    ] = False,
    resource_group: Annotated[
        str | None, typer.Option("--resource-group", "-g", help="Target resource group.")
    ] = None,
    workspace: Annotated[
        str | None, typer.Option("--workspace", "-w", help="Sentinel workspace name.")
    ] = None,
    enable_rules: Annotated[
        bool, typer.Option(help="Create analytics rules enabled (default: disabled).")
    ] = False,
) -> None:
    """Generate analytics rules from the catalog, build the Bicep, then what-if or deploy."""
    from daredevil import deploy as dep

    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    deploy_dir = project_root() / "deploy"
    rules_file = dep.write_rules(detections, deploy_dir)
    console.print(f"[green]generated[/] {rules_file} ({len(detections)} analytics rules)")
    main_file = deploy_dir / "main.bicep"
    if not dep.az_available():
        console.print("[yellow]Azure CLI not found: bicep build skipped (LIVE-PENDING)[/]")
        if not what_if:
            raise typer.Exit(2)
        return
    build = dep.bicep_build(main_file)
    if not build.ok:
        err_console.print(build.output)
        err_console.print("[red]bicep build failed[/]")
        raise typer.Exit(1)
    console.print(f"[green]bicep build ok[/] {main_file}")
    if what_if and not (resource_group and workspace):
        console.print(
            "Offline what-if: template is valid. Resources it would create: 1 data collection "
            f"rule (+ associations), {len(detections)} analytics rules, 1 workbook. Pass "
            "--resource-group and --workspace for an Azure what-if."
        )
        return
    if not (resource_group and workspace):
        err_console.print("[red]--resource-group and --workspace are required to deploy[/]")
        raise typer.Exit(2)
    result = (
        dep.what_if(main_file, resource_group, workspace)
        if what_if
        else dep.deploy(main_file, resource_group, workspace, enable_rules=enable_rules)
    )
    console.print(result.output)
    if not result.ok:
        raise typer.Exit(1)


def _marker_probe(settings: Settings) -> MarkerProbe:
    """Registry marker over WinRM, plus MDE device tags when a live workspace is configured."""
    from daredevil.kingpin.probes import RemotingMarkerProbe
    from daredevil.sources.loganalytics import LogAnalyticsSource

    source = None
    if settings.live.workspace_id:
        source = LogAnalyticsSource(
            settings.live.workspace_id,
            timespan_hours=settings.live.timespan_hours,
            timeout_s=settings.live.query_timeout_s,
        )
    return RemotingMarkerProbe(
        source,
        addresses=settings.kingpin.addresses,
        skip_cert_check=settings.kingpin.skip_cert_check,
    )


@kingpin_app.command("list")
def kingpin_list() -> None:
    """List emulation techniques and the detections they prove."""
    from daredevil.config import resolve_path
    from daredevil.kingpin import catalog

    settings = load_settings()
    folders = catalog.technique_folders(
        resolve_path(settings.kingpin.emulations_dir, "lab/emulations")
    )
    proofs: dict[str, list[str]] = {}
    for det in load_detections(detections_dir(settings)):
        if det.kingpin:
            test = catalog.load_kingpin_test(det.path(det.kingpin))
            proofs.setdefault(test.technique, []).append(det.id)
    table = Table(title="Kingpin techniques")
    for column in ("Technique", "Kind", "ATT&CK", "Proves", "Status"):
        table.add_column(column)
    for technique in sorted(set(folders) | set(proofs)):
        if technique in folders:
            spec = catalog.load_technique(folders[technique])
            kind: str = spec.kind
            attack = ", ".join(spec.attack)
            status = "ready (LAB-PENDING)"
        else:
            kind, attack, status = "-", "-", "[yellow]not built yet[/]"
        table.add_row(technique, kind, attack, ", ".join(sorted(proofs.get(technique, []))), status)
    console.print(table)


@kingpin_app.command("check")
def kingpin_check(
    host: Annotated[str, typer.Option("--host", help="Lab host to check.")],
    technique: Annotated[str, typer.Option("--technique", "-t", help="Technique id.")],
) -> None:
    """Run the safety guard only (allow-list, lab marker, revert script). Changes nothing."""
    from daredevil.kingpin.guard import GuardRefusal, authorize

    settings = load_settings()
    try:
        clearance = authorize(host, technique, settings, _marker_probe(settings))
    except GuardRefusal as refusal:
        err_console.print(f"[red]refused[/] {refusal.code}: {refusal}")
        raise typer.Exit(3) from None
    console.print(
        f"[green]authorized[/] {technique} on {clearance.host.host} "
        f"(marker via {clearance.host.marker}, kind {clearance.technique.kind})"
    )


def _runner(settings: Settings) -> Runner:
    """The live run loop: remoting executor, Sentinel poller and the marker probe."""
    from daredevil.kingpin.lab import RemotingLabExecutor, SentinelAlertPoller
    from daredevil.kingpin.runner import Runner
    from daredevil.sources.loganalytics import AzureLogsRunner

    if not settings.live.workspace_id:
        err_console.print(
            "[red]kingpin run needs a live workspace (DAREDEVIL_LIVE__WORKSPACE_ID) to poll "
            "for alerts[/]"
        )
        raise typer.Exit(2)
    query = AzureLogsRunner(settings.live.workspace_id, timeout_s=settings.live.query_timeout_s)
    return Runner(
        settings,
        probe=_marker_probe(settings),
        executor=RemotingLabExecutor(
            hyperv_host=settings.kingpin.hyperv_host,
            platform=settings.kingpin.platform,
            azure_resource_group=settings.kingpin.azure_resource_group,
            addresses=settings.kingpin.addresses,
            skip_cert_check=settings.kingpin.skip_cert_check,
            timeout_s=settings.kingpin.timeout_s,
        ),
        poller=SentinelAlertPoller(query),
    )


def _print_records(records: list[EvidenceRecord]) -> None:
    table = Table(title="Kingpin evidence")
    for column in ("Technique", "Detection", "Host", "Result", "Time to detect", "Reverted"):
        table.add_column(column)
    for r in records:
        ttd = "-" if r.time_to_detect_s is None else f"{r.time_to_detect_s / 60:.1f} min"
        result = "[green]detected[/]" if r.detected else "[red]missed[/]"
        table.add_row(
            r.technique_id, r.detection_id, r.host, result, ttd, "yes" if r.reverted else "NO"
        )
    console.print(table)


def _write_scorecard(settings: Settings, *, simulated: bool, check: bool) -> bool:
    """Build and write (or check) one scorecard. Returns False when ``check`` finds it stale."""
    from daredevil.kingpin import scorecard as sc
    from daredevil.kingpin.runner import load_evidence, proofs_by_technique, simulate

    detections = load_detections(detections_dir(settings))
    techniques = {
        p.detection_id: technique
        for technique, proofs in proofs_by_technique(settings, detections).items()
        for p in proofs
    }
    records = simulate(settings, detections) if simulated else load_evidence(settings)
    card = sc.build(detections, records, techniques, "simulated" if simulated else "lab")
    docs = project_root() / "docs"
    if check:
        stale = sc.stale(card, docs)
        for path in stale:
            err_console.print(f"[red]x[/] {path.relative_to(project_root())} is stale")
        return not stale
    for path in sc.write(card, docs):
        console.print(f"wrote {path.relative_to(project_root())}")
    if simulated:
        console.print(f"[yellow]{sc.SIMULATED_LABEL}[/]")
    console.print(card.headline)
    return True


@kingpin_app.command("run")
def kingpin_run(
    technique: Annotated[str, typer.Argument(help="Technique id, e.g. KP-ERASE-ETW.")],
    host: Annotated[str, typer.Option("--host", help="Lab host (allow-listed and marked).")],
) -> None:
    """Prove one technique on a lab host: guard, checkpoint, emulate, poll, revert, restore."""
    from daredevil.kingpin.guard import GuardRefusal
    from daredevil.kingpin.runner import KingpinError

    settings = load_settings()
    runner = _runner(settings)
    try:
        records = runner.run(technique, host)
    except GuardRefusal as refusal:
        err_console.print(f"[red]refused[/] {refusal.code}: {refusal}")
        raise typer.Exit(3) from None
    except KingpinError as exc:
        err_console.print(f"[red]failed[/] {exc}")
        raise typer.Exit(1) from None
    _print_records(records)
    _write_scorecard(settings, simulated=False, check=False)


@kingpin_app.command("all")
def kingpin_all(
    host: Annotated[str, typer.Option("--host", help="Lab host (allow-listed and marked).")],
) -> None:
    """Run every script technique on a lab host in turn, then regenerate the scorecard."""
    from daredevil.kingpin.guard import GuardRefusal

    settings = load_settings()
    runner = _runner(settings)
    try:
        records, skipped = runner.run_all(host)
    except GuardRefusal as refusal:
        err_console.print(f"[red]refused[/] {refusal.code}: {refusal}")
        raise typer.Exit(3) from None
    _print_records(records)
    for technique, reason in skipped.items():
        err_console.print(f"[yellow]not run[/] {technique}: {reason}")
    _write_scorecard(settings, simulated=False, check=False)


@kingpin_app.command("scorecard")
def kingpin_scorecard(
    simulated: Annotated[
        bool,
        typer.Option(
            "--simulated", help="Replay offline proof fixtures instead (labelled SIMULATED)."
        ),
    ] = False,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the committed scorecard files are stale.")
    ] = False,
) -> None:
    """Write docs/scorecard.{md,json} and the badge from lab evidence (or the simulated set)."""
    if not _write_scorecard(load_settings(), simulated=simulated, check=check):
        raise typer.Exit(1)


@recorded_app.command("list")
def recorded_list() -> None:
    """List the pinned recordings and the detections each should fire."""
    from daredevil.recorded.catalog import cached_path, load_catalog

    settings = load_settings()
    table = Table(title="Recorded catalog")
    for column in ("ID", "Source", "Format", "Expect", "Cached"):
        table.add_column(column)
    for rec in load_catalog(settings).recordings:
        cached = "yes" if cached_path(settings, rec).exists() else "no"
        table.add_row(rec.id, rec.source, rec.format, ", ".join(rec.expect), cached)
    console.print(table)


@recorded_app.command("fetch")
def recorded_fetch() -> None:
    """Download every pinned recording into the cache, refusing any SHA-256 mismatch."""
    from daredevil.recorded.catalog import fetch, load_catalog

    settings = load_settings()
    failed = False
    for rec in load_catalog(settings).recordings:
        try:
            path, downloaded = fetch(settings, rec)
        except (OSError, ValueError) as exc:
            err_console.print(f"[red]x[/] {rec.id}: {escape(str(exc))}")
            failed = True
            continue
        console.print(f"{'downloaded' if downloaded else 'cached'} {rec.id} -> {path}")
    if failed:
        raise typer.Exit(1)


@recorded_app.command("run")
def recorded_run(
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the committed scorecard files are stale.")
    ] = False,
) -> None:
    """Hunt every recording and write docs/scorecard-recorded.{md,json} and the badge."""
    from daredevil.recorded import catalog as rc

    settings = load_settings()
    try:
        card = rc.build(settings)
    except (OSError, ValueError, RuntimeError) as exc:
        err_console.print(f"[red]{escape(str(exc))}[/]")
        raise typer.Exit(2) from None
    total = len(load_detections(detections_dir(settings)))
    docs = project_root() / "docs"
    if check:
        stale = rc.stale(card, docs, total)
        for path in stale:
            err_console.print(f"[red]x[/] {path.relative_to(project_root())} is stale")
        if stale:
            raise typer.Exit(1)
        return
    for path in rc.write(card, docs, total):
        console.print(f"wrote {path.relative_to(project_root())}")
    for row in card.rows:
        if row.missed:
            err_console.print(f"[yellow]missed[/] {row.id}: {', '.join(row.missed)}")
    console.print(
        f"{card.proven} of {total} detections fire on {card.recordings} public recordings"
    )


@recorded_app.command("check")
def recorded_check() -> None:
    """Offline: the committed recorded scorecard matches the catalog and the detection count."""
    from daredevil.recorded import catalog as rc

    settings = load_settings()
    docs = project_root() / "docs"
    card = rc.committed(docs)
    if card is None:
        err_console.print("[red]x[/] docs/scorecard-recorded.json is missing")
        raise typer.Exit(1)
    problems = rc.check_committed(card, rc.load_catalog(settings), docs, settings)
    for problem in problems:
        err_console.print(f"[red]x[/] {problem}")
    if problems:
        raise typer.Exit(1)
    console.print(
        f"recorded scorecard OK: {card.proven} detections on {card.recordings} recordings"
    )


@app.command("import")
def import_recording(
    fmt: Annotated[str, typer.Argument(help="Recording format: otrf or evtx.")],
    path: Annotated[Path, typer.Argument(help="Recording file (.zip/.tar.gz/.json or .evtx).")],
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Write a fixture directory here instead of hunting."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print findings as JSON.")] = False,
) -> None:
    """Hunt a recording with every detection, or convert it into an offline fixture."""
    from daredevil.recorded.fixture import write_fixture
    from daredevil.recorded.importers import read_recording
    from daredevil.recorded.source import RecordedSource

    if fmt not in ("otrf", "evtx"):
        err_console.print("[red]format must be otrf or evtx[/]")
        raise typer.Exit(2)
    try:
        events = read_recording(path, fmt)
    except (OSError, ValueError, RuntimeError) as exc:
        err_console.print(f"[red]{escape(str(exc))}[/]")
        raise typer.Exit(2) from None
    if not events:
        err_console.print("[red]no usable events in the recording[/]")
        raise typer.Exit(2)
    if out is not None:
        try:
            write_fixture(events, out, name=out.name, description=f"Imported from {path.name}")
        except FileExistsError as exc:
            err_console.print(f"[red]{escape(str(exc))}[/]")
            raise typer.Exit(2) from None
        console.print(f"wrote {len(events)} events to {out} (hunt it with --offline {out})")
        return
    settings = load_settings()
    source = RecordedSource(path.name, events)
    start, end = source.time_range()
    detections = load_detections(detections_dir(settings))
    result = run_detections(source, settings, detections, start - timedelta(days=1), end)
    if as_json:
        payload = {
            "source": result.source,
            "events": len(events),
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "errors": result.errors,
        }
        console.print_json(json.dumps(payload))
    else:
        console.print(f"{len(events)} events from {escape(path.name)}")
        render_hunt(result)
    if result.errors:
        raise typer.Exit(3)


def _watch_parts(
    settings: Settings, offline: Path | None, state: Path | None
) -> tuple[TelemetrySource, StateStore, list[Sink]]:
    from daredevil.watch.outputs import build_sinks
    from daredevil.watch.state import StateStore

    try:
        source = open_source(settings, offline)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    store_path = state or resolve_path(settings.watch.state, "state/watch.sqlite")
    store = StateStore(store_path)
    sinks, problems = build_sinks(settings.watch.outputs, root=project_root())
    for problem in problems:
        err_console.print(f"[yellow]output skipped[/] {escape(problem)}")
    return source, store, sinks


def _print_run(report: RunReport) -> None:
    stamp = report.now.strftime("%Y-%m-%d %H:%M")
    for alert in report.alerts:
        style = SEVERITY_STYLE.get(alert.severity, "")
        if alert.kind == "heartbeat":
            console.print(f"{stamp} [dim]heartbeat[/] {escape(alert.summary)}")
            continue
        console.print(
            f"{stamp} [{style}]{alert.kind:<9}[/] {alert.host_id} {alert.severity:<8} "
            f"{', '.join(alert.detections)}  {escape(alert.summary)[:120]}"
        )
    for line in report.delivery_failures:
        err_console.print(f"[yellow]delivery failed[/] {escape(line)}")
    for detection_id, error in report.errors.items():
        err_console.print(f"[red]error[/] {detection_id}: {escape(error)}")


StateOpt = Annotated[
    Path | None, typer.Option("--state", help="SQLite state file (default: watch.state).")
]


@watch_app.command("run")
def watch_run(
    offline: OfflineOpt = None,
    once: Annotated[
        bool, typer.Option("--once", help="One run, then exit with a status code.")
    ] = False,
    state: StateOpt = None,
) -> None:
    """Hunt every interval, fold findings into incidents, send alerts to every output.

    Exit codes with --once: 0 nothing open at watch.fail_on or above, 4 something is,
    3 detection errors or an alert dropped after its retries, 2 bad setup.
    """
    from datetime import UTC, datetime

    from daredevil.watch.loop import forever, run_once

    settings = load_settings()
    source, store, sinks = _watch_parts(settings, offline, state)
    detections = load_detections(detections_dir(settings))
    if source.simulated:
        console.print(f"[yellow]{SIMULATED_LABEL}[/]")
    try:
        if once:
            now = source.time_range()[1] if offline else datetime.now(UTC)
            report = run_once(settings, source, detections, store, sinks, now)
            _print_run(report)
            raise typer.Exit(report.exit_code(settings.watch.fail_on))
        console.print(
            f"watching every {settings.watch.interval_minutes} min; "
            f"{len(sinks)} output(s); Ctrl-C to stop"
        )
        with contextlib.suppress(KeyboardInterrupt):
            forever(settings, source, detections, store, sinks, on_run=_print_run)
    finally:
        store.close()


@watch_app.command("replay")
def watch_replay(
    offline: Annotated[Path, typer.Option("--offline", help="Fixture directory to replay.")],
    step: Annotated[str, typer.Option(help="Simulated time between runs, e.g. 15m, 1h.")] = "1h",
    hours: Annotated[
        float | None,
        typer.Option(help="Replay only the last N hours of the fixture (default: all of it)."),
    ] = None,
    state: StateOpt = None,
    outputs: Annotated[
        bool, typer.Option("--outputs", help="Also send to the configured outputs.")
    ] = False,
) -> None:
    """Replay a fixture through watch on a simulated clock (SIMULATED; in-memory state)."""
    from daredevil.watch.loop import replay
    from daredevil.watch.outputs import build_sinks
    from daredevil.watch.state import StateStore

    settings = load_settings()
    source = open_source(settings, offline)
    first, last = source.time_range()
    begin = last - timedelta(hours=hours) if hours else first + parse_duration(step)
    store = StateStore(state or ":memory:")
    sinks: list[Sink] = []
    if outputs:
        sinks, problems = build_sinks(settings.watch.outputs, root=project_root())
        for problem in problems:
            err_console.print(f"[yellow]output skipped[/] {escape(problem)}")
    detections = load_detections(detections_dir(settings))
    console.print(f"[yellow]{SIMULATED_LABEL}[/]")
    try:
        reports = replay(
            settings, source, detections, store, sinks,
            start=begin, end=last, step=parse_duration(step), on_run=_print_run,
        )  # fmt: skip
        kinds = [a.kind for r in reports for a in r.alerts if a.kind != "heartbeat"]
        console.print(
            f"{len(reports)} runs: {kinds.count('opened')} opened, "
            f"{kinds.count('escalated')} escalated, {kinds.count('resolved')} resolved"
        )
    finally:
        store.close()


@watch_app.command("status")
def watch_status(state: StateOpt = None) -> None:
    """Open incidents, queued alerts and the last runs from the state store."""
    from daredevil.watch.state import StateStore

    settings = load_settings()
    path = state or resolve_path(settings.watch.state, "state/watch.sqlite")
    if not path.exists():
        err_console.print(f"[red]no state at {path}[/] (run `daredevil watch run` first)")
        raise typer.Exit(2)
    store = StateStore(path)
    try:
        table = Table(title="Open incidents")
        for column in ("Incident", "Host", "Severity", "Since", "Detections"):
            table.add_column(column)
        for inc in store.incidents("open"):
            table.add_row(
                inc.incident_id, inc.host_id, inc.severity,
                inc.first_seen.strftime("%Y-%m-%d %H:%M"), ", ".join(inc.detections),
            )  # fmt: skip
        console.print(table)
        console.print(f"{store.outbox_size()} alert(s) waiting to be delivered")
        for run in store.runs(5):
            console.print(
                f"run {run['now']}: {run['findings']} findings, {len(run['alerts'])} alerts, "
                f"{len(run['errors'])} errors"
            )
    finally:
        store.close()


@watch_app.command("test")
def watch_test() -> None:
    """Send one test alert to every configured output, and say which ones worked."""
    from datetime import UTC, datetime

    from daredevil.watch.incidents import Alert
    from daredevil.watch.outputs import build_sinks

    settings = load_settings()
    sinks, problems = build_sinks(settings.watch.outputs, root=project_root())
    for problem in problems:
        err_console.print(f"[red]x[/] {escape(problem)}")
    alert = Alert(
        kind="heartbeat",
        time=datetime.now(UTC),
        title="Daredevil test alert",
        summary="Sent by `daredevil watch test`. No action needed.",
    )
    failed = bool(problems)
    for sink in sinks:
        try:
            sink.send(alert)
        except Exception as exc:
            err_console.print(f"[red]x[/] {sink.name}: {escape(str(exc))}")
            failed = True
        else:
            console.print(f"[green]ok[/] {sink.name}")
    if not sinks and not problems:
        err_console.print("no outputs configured (watch.outputs)")
    if failed:
        raise typer.Exit(1)


@detections_app.command("validate")
def detections_validate(
    directory: Annotated[
        Path | None, typer.Argument(help="Detections folder (default: <repo>/detections).")
    ] = None,
) -> None:
    """Validate every detection.yaml against the schema, check files exist and IDs are unique."""
    folder = directory or detections_dir(load_settings())
    detections, problems = validate_directory(folder)
    for problem in problems:
        err_console.print(f"[red]x[/] {problem}")
    if problems:
        raise typer.Exit(1)
    console.print(f"[green]ok[/] {len(detections)} detection(s) valid in {folder}")


@export_app.command("site")
def export_site_data(
    out: Annotated[
        Path | None, typer.Argument(help="Output folder (default: <repo>/web/.site-data).")
    ] = None,
    offline: OfflineOpt = None,
) -> None:
    """Static data for the project site: the demo day's API responses (Verdict offline), the
    detection catalog and the project status. Always fixture data, labelled SIMULATED."""
    from daredevil.radar.api import default_offline
    from daredevil.site_export import export_site

    settings = load_settings()
    target = out or project_root() / "web" / ".site-data"
    report = export_site(settings, offline or default_offline(settings), target)
    console.print(
        f"[green]wrote[/] {target}: {len(report['cases'])} case file(s), "
        f"{report['detections']} detections, lab {report['status']['lab']['run']}/"
        f"{report['status']['lab']['total']} run [dim](SIMULATED demo data)[/]"
    )


@export_app.command("layer")
def export_layer(
    out: Annotated[
        Path | None, typer.Argument(help="Output file (default: <repo>/docs/attack-layer.json).")
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the committed layer is out of date.")
    ] = False,
) -> None:
    """ATT&CK Navigator layer: each technique scored by its detections' best evidence tier."""
    from daredevil.attack import version
    from daredevil.coverage.navigator import evidence_tiers, layer, render

    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    docs = project_root() / "docs"
    text = render(layer(detections, evidence_tiers(detections, docs), version()))
    target = out or docs / "attack-layer.json"
    if check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            err_console.print(f"[red]x[/] {target} is stale; run daredevil export layer")
            raise typer.Exit(1)
        console.print(f"ok {target.name} is current")
        return
    target.write_text(text, encoding="utf-8")
    console.print(f"wrote {target}")


@export_app.command("ndjson")
def export_ndjson(
    fixture: Annotated[Path, typer.Argument(help="Fixture directory to export.")],
    out: Annotated[Path, typer.Argument(help="Folder to write the export to.")],
) -> None:
    """A fixture as an ECS NDJSON export: what the generic NDJSON source reads (v10)."""
    from daredevil.ndjson_export import export
    from daredevil.sources import FixtureSource

    source = FixtureSource(fixture)
    files = export(source, name=source.manifest.name, description=source.manifest.description)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")
    console.print(f"wrote {len(files)} files to {out}: hunt it with --offline {out}")


@export_app.command("sigma")
def export_sigma(
    out: Annotated[
        Path | None, typer.Argument(help="Output folder (default: <repo>/sigma-export).")
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Validate with pySigma only; write nothing.")
    ] = False,
) -> None:
    """Validate every Sigma rule with pySigma and export them as DD-XXX-<slug>.yml."""
    from daredevil.sigma_export import SKIPPED_VALIDATORS, export

    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    target = out or project_root() / "sigma-export"
    report = export(detections, None if check else target, check_only=check)
    for problem in report.problems:
        err_console.print(f"[red]x[/] {problem}")
    skipped = ", ".join(sorted(SKIPPED_VALIDATORS))
    console.print(
        f"pySigma: {report.rules} rule(s) in {len(detections) - len(report.skipped)} "
        f"detection(s), {len(report.problems)} problem(s) "
        f"[dim](validators skipped: {skipped}; ATT&CK tags are checked offline)[/]"
    )
    if report.skipped:
        console.print(f"[dim]No Sigma rule (see each README): {', '.join(report.skipped)}[/]")
    if report.problems:
        raise typer.Exit(1)
    if not check:
        console.print(f"[green]Exported {len(report.exported)} file(s) to {target}[/]")


@scent_app.command("update")
def scent_update(
    loldrivers: Annotated[
        Path | None, typer.Option(help="Local LOLDrivers drivers.json instead of downloading.")
    ] = None,
    ms_blocklist: Annotated[
        Path | None,
        typer.Option(help="Local VulnerableDriverBlockList.zip instead of downloading."),
    ] = None,
    out: Annotated[
        Path | None, typer.Option(help="Snapshot path (default: scent.snapshot).")
    ] = None,
) -> None:
    """Refresh the driver snapshot: hashes and names only, never driver files."""
    from datetime import UTC, datetime

    from daredevil.config import resolve_path
    from daredevil.senses import scent

    settings = load_settings()
    lol_bytes = loldrivers.read_bytes() if loldrivers else scent.fetch(scent.LOLDRIVERS_URL)
    ms_bytes = ms_blocklist.read_bytes() if ms_blocklist else scent.fetch(scent.MS_BLOCKLIST_URL)
    ms = scent.ms_blocklist_from_zip(ms_bytes)
    header, entries = scent.build_snapshot(json.loads(lol_bytes), ms, datetime.now(UTC))
    target = out or resolve_path(settings.scent.snapshot, "")
    scent.write_snapshot(target, header, entries)
    info = header["sources"]
    console.print(
        f"[green]{len(entries)} driver hashes[/] from LOLDrivers "
        f"({info['loldrivers']['drivers']} drivers), "
        f"{info['ms_blocklist']['matched_to_loldrivers']} also on the Microsoft blocklist "
        f"(policy {ms.version}) -> {target}"
    )


@scent_app.command("watchlist")
def scent_watchlist(
    out: Annotated[Path, typer.Argument(help="CSV to upload as watchlist DaredevilDriverIntel.")],
) -> None:
    """Export the driver intelligence as a Sentinel watchlist CSV (SearchKey: SHA256)."""
    import csv

    from daredevil.config import resolve_path
    from daredevil.senses import scent

    settings = load_settings()
    intel = scent.load_intel(resolve_path(p, "") for p in settings.scent.drivers_files)
    rows = scent.watchlist_rows(intel)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=scent.WATCHLIST_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    console.print(f"{len(rows)} rows from {', '.join(intel.sources)} -> {out}")


@detections_app.command("catalog")
def detections_catalog(
    check: Annotated[
        bool, typer.Option("--check", help="Fail if docs/detections.md is out of date.")
    ] = False,
) -> None:
    """Generate docs/detections.md from the detection folders."""
    from daredevil.catalog import render

    settings = load_settings()
    root = project_root()
    target = root / "docs" / "detections.md"
    text = render(load_detections(detections_dir(settings)), root)
    current = target.read_text(encoding="utf-8") if target.is_file() else ""
    if check:
        if current != text:
            err_console.print(f"[red]{target} is stale[/]: run `daredevil detections catalog`")
            raise typer.Exit(1)
        console.print(f"[green]ok[/] {target.name} is current")
        return
    target.write_bytes(text.encode("utf-8"))
    console.print(f"[green]wrote[/] {target}")


@detections_app.command("list")
def detections_list() -> None:
    """List the detection catalog."""
    detections = load_detections(detections_dir(load_settings()))
    table = Table(title="Daredevil detections")
    for col in ("ID", "Name", "Family", "Module", "Severity", "ATT&CK", "Status"):
        table.add_column(col)
    for d in detections:
        table.add_row(
            d.id,
            d.name,
            "/".join(d.families),
            " + ".join(d.modules),
            d.severity,
            ", ".join(d.attack),
            d.status,
        )
    console.print(table)


def render_hunt(result: HuntResult) -> None:
    header = f"source [bold]{result.source}[/]  window {result.start:%Y-%m-%d %H:%M} → "
    header += f"{result.end:%Y-%m-%d %H:%M} UTC  detections run: {len(result.detections_run)}"
    console.print(header)
    if result.simulated:
        console.print(f"[dim]{SIMULATED_LABEL}[/]")
    for det_id, error in result.errors.items():
        err_console.print(f"[red]error[/] {det_id}: {error}")
    for line in result.expired_suppressions:
        err_console.print(f"[yellow]expired suppression, no longer applied[/] {escape(line)}")
    if result.suppressed:
        console.print(f"[dim]{len(result.suppressed)} finding(s) suppressed by config.[/]")
    if not result.findings:
        console.print("[green]No findings.[/] Every sense is where its baseline says it should be.")
        return
    table = Table(title=f"{len(result.findings)} finding(s)")
    for col in ("Severity", "Detection", "Host", "First seen", "Conf.", "Summary"):
        table.add_column(col, overflow="fold")
    for f in result.findings:
        style = SEVERITY_STYLE[f.severity]
        table.add_row(
            f"[{style}]{f.severity}[/]",
            f"{f.detection_id} {f.title}",
            f.host_id,
            f"{f.first_seen:%m-%d %H:%M}",
            f"{f.confidence:.2f}",
            f.summary,
        )
    console.print(table)


def render_cases(cases: list[Case]) -> None:
    if not cases:
        return
    table = Table(title=f"{len(cases)} case(s), findings grouped per host (BUILD_PLAN §6.4)")
    for col in ("Case", "Severity", "Host", "Window", "Families", "ATT&CK", "Findings"):
        table.add_column(col, overflow="fold")
    for c in cases:
        style = SEVERITY_STYLE[c.severity]
        table.add_row(
            c.case_id,
            f"[{style}]{c.severity}[/]",
            c.host_id,
            f"{c.first_seen:%m-%d %H:%M} → {c.last_seen:%m-%d %H:%M}",
            ", ".join(c.families),
            ", ".join(c.attack),
            ", ".join(dict.fromkeys(f.detection_id for f in c.findings)),
        )
    console.print(table)


def case_json(case: Case) -> dict[str, object]:
    data = case.model_dump(mode="json", exclude={"findings"})
    data["finding_ids"] = [f.finding_id for f in case.findings]
    data["detections"] = list(dict.fromkeys(f.detection_id for f in case.findings))
    return data


@app.command()
def hosts(
    offline: OfflineOpt = None,
    demo: Annotated[
        bool, typer.Option("--demo", help="Use the bundled demo scenario (offline).")
    ] = False,
) -> None:
    """Per-host sense status at the end of the window (the text Radar view)."""
    from daredevil.radar.api import default_offline, load_snapshot

    settings = load_settings()
    if demo:
        offline = default_offline(settings)
    try:
        snap = load_snapshot(settings, offline, settings.hunt.since_hours)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    from daredevil.radar.text import LEGEND, radar_table

    title = f"Radar at {snap.end:%Y-%m-%d %H:%M} UTC ({snap.source})"
    if snap.simulated:
        title += f" [yellow]{SIMULATED_LABEL}[/]"
    console.print(radar_table(snap, title=title))
    for h in snap.hosts:
        if h.case_ids:
            console.print(f"{h.host_id}: case {', '.join(h.case_ids)}")
    console.print(LEGEND)


@app.command()
def verdict(
    case_id: Annotated[
        str | None, typer.Argument(help="Case ID from `hunt` (default: the most severe case).")
    ] = None,
    offline: OfflineOpt = None,
    demo: Annotated[
        bool, typer.Option("--demo", help="Use the bundled demo scenario (offline).")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the case file as JSON.")] = False,
    out: Annotated[
        Path | None, typer.Option(help="Also write the markdown case file here.")
    ] = None,
) -> None:
    """Write the Verdict case file for a case (read-only; recommends, never acts)."""
    from daredevil.radar.api import default_offline, load_snapshot
    from daredevil.verdict.casefile import render_markdown
    from daredevil.verdict.llm import use_model, verdict_for

    settings = load_settings()
    if demo:
        offline = default_offline(settings)
    try:
        snap = load_snapshot(settings, offline, settings.hunt.since_hours)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    if not snap.cases:
        console.print("No cases in this window: nothing for Verdict to write.")
        return
    chosen = case_id or max(snap.cases, key=lambda c: SEVERITY_ORDER[c.severity]).case_id
    if snap.case(chosen) is None:
        err_console.print(
            f"[red]no case {chosen}[/] (cases: {', '.join(c.case_id for c in snap.cases)})"
        )
        raise typer.Exit(2)
    if not use_model(settings):
        err_console.print("[dim]Verdict offline: no Anthropic credential, rule-based case file[/]")
    case_file = verdict_for(
        snap, chosen, settings, source_factory=lambda: open_source(settings, offline)
    )
    markdown = render_markdown(case_file)
    if out:
        out.write_text(markdown, encoding="utf-8")
        err_console.print(f"[green]wrote[/] {out}")
    if as_json:
        console.print_json(case_file.model_dump_json())
    else:
        from rich.markdown import Markdown

        console.print(Markdown(markdown))


@app.command()
def demo(
    pace: Annotated[
        float, typer.Option(help="Seconds to pause between beats (0 for scripts and CI).")
    ] = 0.0,
    offline: OfflineOpt = None,
) -> None:
    """The offline end-to-end story (BUILD_PLAN §11): radar, WFP silencing, DD-003, DD-001,
    Verdict, scorecard. Fixture replay, clearly labelled SIMULATED."""
    from daredevil import demo as story
    from daredevil.radar.api import default_offline, load_snapshot
    from daredevil.verdict.llm import verdict_for

    settings = load_settings()
    fixture = offline or default_offline(settings)
    with console.status("Replaying the demo day through every detection…"):
        snap = load_snapshot(settings, fixture, settings.hunt.since_hours)
        try:
            beats = story.find_beats(snap)
        except story.DemoError as exc:
            err_console.print(f"[red]demo broken:[/] {exc}")
            raise typer.Exit(1) from exc
        case_file = verdict_for(
            snap, beats.case_id, settings, source_factory=lambda: open_source(settings, fixture)
        )
    story.run(console, snap, case_file, story.load_scorecards(), pace=pace)


@app.command()
def serve(
    offline: OfflineOpt = None,
    host: Annotated[str, typer.Option(help="Interface to bind.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8000,
) -> None:
    """Serve the Radar API (and the built web UI). Offline demo data unless told otherwise."""
    import uvicorn

    from daredevil.radar.api import (
        TokenError,
        allowed_hosts_for,
        create_app,
        default_offline,
        require_token,
    )

    settings = load_settings()
    try:
        token = require_token(
            host, os.environ.get(settings.api.token_env) or None, settings.api.min_token_chars
        )
    except TokenError as exc:
        err_console.print(f"[red]refusing to serve:[/] {exc}")
        raise typer.Exit(2) from exc
    if offline is None and not settings.live.workspace_id:
        offline = default_offline(settings)
    console.print(
        f"Radar on http://{host}:{port}  "
        f"([yellow]{'offline: ' + str(offline) if offline else 'live workspace'}[/])"
    )
    if token:
        console.print(f"API token required. Browser sign-in: http://{host}:{port}/auth?t=<token>")
    radar = create_app(settings, offline, allowed_hosts=allowed_hosts_for(host), token=token)
    uvicorn.run(radar, host=host, port=port, log_level="warning")


@app.command()
def mcp(offline: OfflineOpt = None) -> None:
    """Read-only MCP server over stdio for agents (Claude, Copilot, Sentinel MCP). See docs/mcp.md.

    Every tool reads one hunt snapshot; nothing is written anywhere except the audit log.
    """
    from daredevil.mcp_server import build, serve

    settings = load_settings()
    serve(build(settings, offline))


@app.command("eval")
def eval_verdict(
    model: Annotated[
        str, typer.Option(help="scripted (CI), obedient (a model that follows injections), live.")
    ] = "scripted",
    suite: Annotated[str, typer.Option(help="golden, injection or all.")] = "all",
    as_json: Annotated[bool, typer.Option("--json", help="Print results as JSON.")] = False,
) -> None:
    """Score Verdict on golden cases and hold it to the prompt-injection guards.

    Exit 1 when a case fails. With --model obedient the golden suite is expected to fail (it
    proves the checks bite) while every injection guard must still hold.
    """
    from daredevil.verdict import evals

    if model not in ("scripted", "obedient", "live"):
        err_console.print(f"[red]unknown model {model!r}[/]")
        raise typer.Exit(2)
    suites = ("golden", "injection") if suite == "all" else (suite,)
    if not set(suites) <= {"golden", "injection"}:
        err_console.print(f"[red]unknown suite {suite!r}[/]")
        raise typer.Exit(2)
    if model == "live":
        from daredevil.verdict.llm import has_credentials

        if not has_credentials():
            err_console.print(
                "[red]--model live needs ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN[/]"
            )
            raise typer.Exit(2)
    settings = load_settings()
    results = evals.run(settings, model, suites)  # type: ignore[arg-type]
    if as_json:
        console.print_json(json.dumps([r.to_json() for r in results]))
    else:
        table = Table(title=f"Verdict eval, model: {model}")
        for column in ("Suite", "Case", "Score", "Result", "Failed checks"):
            table.add_column(column)
        for r in results:
            failed = r.error or ", ".join(c.name for c in r.checks if not c.passed)
            mark = "[green]pass[/]" if r.passed else "[red]fail[/]"
            table.add_row(r.suite, r.case_id, f"{r.score:.0%}", mark, escape(failed))
        console.print(table)
    if any(not r.passed for r in results):
        raise typer.Exit(1)


@app.command()
def coverage(
    offline: OfflineOpt = None,
    inventory: Annotated[
        Path | None,
        typer.Option(help="Expected hosts: CSV or Entra export (default: coverage.inventory)."),
    ] = None,
    days: Annotated[
        int | None, typer.Option(help="Look back N days (default: coverage.lookback_days).")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the report as JSON.")] = False,
    markdown: Annotated[
        Path | None, typer.Option(help="Also write the report as Markdown to this file.")
    ] = None,
    strict: Annotated[
        bool, typer.Option("--strict", help="Exit 1 when any blind spot is found.")
    ] = False,
) -> None:
    """What should be seen, and is it: hosts per sense, rule health, blind spots (read-only)."""
    from daredevil.coverage.inventory import InventoryError, inventory_path, load_inventory
    from daredevil.coverage.report import build_report

    settings = load_settings()
    try:
        source = open_source(settings, offline)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    path = inventory or inventory_path(settings, source)
    try:
        expected = load_inventory(path) if path is not None else []
    except InventoryError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    start, end = hunt_window(source, timedelta(days=days or settings.coverage.lookback_days))
    start = max(start, source.time_range()[0])
    detections = load_detections(detections_dir(settings))
    report = build_report(
        source, settings, detections, start, end, expected, path.name if path else None
    )
    if markdown is not None:
        markdown.write_text(report.to_markdown(), encoding="utf-8")
    if as_json:
        console.print_json(json.dumps(report.to_json()))
    else:
        _render_coverage(report)
    if strict and report.blind_spots():
        raise typer.Exit(1)


def _render_coverage(report: CoverageReport) -> None:
    from daredevil.models import SENSES

    if report.simulated:
        console.print("[yellow]SIMULATED: fixture data[/]")
    hosts = Table(title=f"Coverage {report.start:%Y-%m-%d} to {report.end:%Y-%m-%d}")
    hosts.add_column("Host", no_wrap=True)
    hosts.add_column("Status", no_wrap=True)
    for sense in SENSES:
        hosts.add_column(sense, justify="right")
    colour = {"never_seen": "red", "no_edr": "red", "partial": "yellow", "covered": "green"}
    for h in report.hosts:
        cells = [str(h.senses[s].events) if h.senses[s].events else "-" for s in SENSES]
        hosts.add_row(h.host_id, f"[{colour[h.status]}]{h.status}[/]", *cells)
    console.print(hosts)
    bad = [r for r in report.rules if r.status != "ok"]
    ok = len(report.rules) - len(bad)
    console.print(f"Rule health: {ok} of {len(report.rules)} rules have all their tables fresh.")
    spots = report.blind_spots()
    if not spots:
        console.print("[green]No blind spots found.[/]")
        return
    console.print(f"[red]{len(spots)} blind spot(s):[/]")
    for line in spots:
        console.print(f"  - {escape(line)}")


@app.command()
def lag(
    hours: Annotated[int, typer.Option(help="Measure over the last N hours.")] = 24,
    as_json: Annotated[bool, typer.Option("--json", help="Print rows as JSON.")] = False,
) -> None:
    """How late each table's rows arrive in the workspace (live only, read-only KQL).

    Compares the worst p95 with heartbeat.ingestion_lag_minutes: windows newer than that are
    not judged, so it should sit above the p95 or half-ingested windows look like gaps.
    """
    from daredevil.sources.loganalytics import LogAnalyticsSource

    settings = load_settings()
    try:
        source = open_source(settings, None)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/] (lag is measured on a live workspace)")
        raise typer.Exit(2) from exc
    if not isinstance(source, LogAnalyticsSource):  # pragma: no cover - open_source contract
        raise typer.Exit(2)
    rows = source.ingestion_lag(hours)
    if as_json:
        console.print_json(json.dumps(rows, default=str))
        return
    table = Table(title=f"Ingestion lag, last {hours} h (seconds)")
    for column in ("Table", "Rows", "p50", "p95", "p99", "max"):
        table.add_column(column, justify="right" if column != "Table" else "left")
    worst = 0.0
    for row in rows:
        p95 = float(row.get("P95") or 0)
        worst = max(worst, p95)
        table.add_row(
            str(row.get("Table")), str(row.get("Rows")), f"{float(row.get('P50') or 0):.0f}",
            f"{p95:.0f}", f"{float(row.get('P99') or 0):.0f}", f"{float(row.get('MaxS') or 0):.0f}",
        )  # fmt: skip
    console.print(table)
    setting = settings.heartbeat.ingestion_lag_minutes
    if worst > setting * 60:
        err_console.print(
            f"[yellow]p95 lag {worst / 60:.1f} min is above heartbeat.ingestion_lag_minutes "
            f"({setting}); raise it or recent windows will look like gaps[/]"
        )
    else:
        console.print(f"heartbeat.ingestion_lag_minutes ({setting}) covers the worst p95.")


@app.command()
def profiles() -> None:
    """EDR vendor profiles: which product is the EDR, and which detections each one runs."""
    from daredevil.products import load_catalog
    from daredevil.profiles import active_profile, load_profiles, split

    settings = load_settings()
    detections = load_detections(detections_dir(settings))
    current = active_profile(settings).id
    catalog = load_catalog(settings)
    table = Table(title="EDR vendor profiles")
    for column in ("Profile", "EDR", "Binaries", "Detections", "Skipped (Defender only)"):
        table.add_column(column)
    for prof in load_profiles().values():
        run, skipped = split(detections, prof)
        binaries = sorted({b for p in prof.edr_products(catalog) for b in p.binaries})
        table.add_row(
            prof.id + (" *" if prof.id == current else ""),
            prof.name,
            ", ".join(binaries[:3]) + (" ..." if len(binaries) > 3 else ""),
            str(len(run)),
            ", ".join(d.id for d in skipped) or "-",
        )
    console.print(table)
    console.print("* active (edr.profile). Use hunt --profile ID to try another.")


@app.command()
def hunt(
    offline: OfflineOpt = None,
    since: Annotated[str | None, typer.Option(help="Look-back window, e.g. 24h, 90m, 7d.")] = None,
    host: Annotated[str | None, typer.Option(help="Only report this host.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print findings as JSON.")] = False,
    profile: Annotated[
        str | None,
        typer.Option(help="EDR vendor profile (default: edr.profile). See `daredevil profiles`."),
    ] = None,
) -> None:
    """Run every detection and print findings."""
    settings = load_settings()
    if profile:
        settings = settings.model_copy(
            update={"edr": settings.edr.model_copy(update={"profile": profile})}
        )
    try:
        source = open_source(settings, offline)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    window = parse_duration(since) if since else timedelta(hours=settings.hunt.since_hours)
    start, end = hunt_window(source, window)
    detections = load_detections(detections_dir(settings))
    from daredevil.profiles import UnknownProfileError, active_profile

    try:
        active_profile(settings)
    except UnknownProfileError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    result = run_grouped(source, settings, detections, start, end, host_id=host)
    cases = correlate(result.findings, timedelta(minutes=settings.correlation.case_window_minutes))
    if as_json:
        payload = {
            "source": result.source,
            "simulated": result.simulated,
            "start": result.start.isoformat(),
            "end": result.end.isoformat(),
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "cases": [case_json(c) for c in cases],
            "errors": result.errors,
            "suppressed": [f.model_dump(mode="json") for f in result.suppressed],
            "expired_suppressions": result.expired_suppressions,
            "profile": settings.edr.profile,
            "not_applicable": result.not_applicable,
        }
        console.print_json(json.dumps(payload))
    else:
        render_hunt(result)
        render_cases(cases)
        if result.not_applicable:
            console.print(
                f"Profile {settings.edr.profile}: {len(result.not_applicable)} Defender-only "
                f"detections not run ({', '.join(result.not_applicable)})."
            )
    if result.errors:
        raise typer.Exit(3)
    worst = max((SEVERITY_ORDER[f.severity] for f in result.findings), default=-1)
    if worst >= SEVERITY_ORDER["high"] and not as_json:
        console.print("[red]High-severity findings present.[/]")
