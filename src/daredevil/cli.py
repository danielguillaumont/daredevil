"""Daredevil command-line interface."""

from __future__ import annotations

import contextlib
import json
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.table import Table

from daredevil import __version__
from daredevil.config import Settings, detections_dir, load_settings, project_root
from daredevil.detections.registry import load_detections, validate_directory
from daredevil.detections.runner import HuntResult, hunt_window, run_detections
from daredevil.models import SEVERITY_ORDER
from daredevil.sources import open_source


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

console = Console()
err_console = Console(stderr=True)

SEVERITY_STYLE = {"low": "cyan", "medium": "yellow", "high": "red", "critical": "bold white on red"}
SIMULATED_LABEL = "SIMULATED — fixture replay, not lab evidence"

OfflineOpt = Annotated[
    Path | None,
    typer.Option("--offline", help="Fixture directory to read instead of a live workspace."),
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


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Daredevil: when your EDR goes blind, Daredevil still fights."""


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


@app.command()
def hunt(
    offline: OfflineOpt = None,
    since: Annotated[str | None, typer.Option(help="Look-back window, e.g. 24h, 90m, 7d.")] = None,
    host: Annotated[str | None, typer.Option(help="Only report this host.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print findings as JSON.")] = False,
) -> None:
    """Run every detection and print findings."""
    settings = load_settings()
    try:
        source = open_source(settings, offline)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from exc
    window = parse_duration(since) if since else timedelta(hours=settings.hunt.since_hours)
    start, end = hunt_window(source, window)
    detections = load_detections(detections_dir(settings))
    result = run_detections(source, settings, detections, start, end, host_id=host)
    if as_json:
        payload = {
            "source": result.source,
            "simulated": result.simulated,
            "start": result.start.isoformat(),
            "end": result.end.isoformat(),
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "errors": result.errors,
        }
        console.print_json(json.dumps(payload))
    else:
        render_hunt(result)
    if result.errors:
        raise typer.Exit(3)
    worst = max((SEVERITY_ORDER[f.severity] for f in result.findings), default=-1)
    if worst >= SEVERITY_ORDER["high"] and not as_json:
        console.print("[red]High-severity findings present.[/]")
