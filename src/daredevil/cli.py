"""Daredevil command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console

from daredevil import __version__
from daredevil.config import Settings, project_root

app = typer.Typer(
    name="daredevil",
    help="Detect EDR blinding by treating silence as a signal.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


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
