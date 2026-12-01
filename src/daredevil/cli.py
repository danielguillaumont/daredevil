"""Daredevil command-line interface."""

from __future__ import annotations

import typer
from rich.console import Console

from daredevil import __version__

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
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version."
    ),
) -> None:
    """Daredevil: when your EDR goes blind, Daredevil still fights."""
