"""The text Radar view: one Rich table row per host, one coloured count per sense."""

from __future__ import annotations

from rich.table import Table

from daredevil.radar.state import Frame, RadarSnapshot

LIGHT_STYLE = {"green": "green", "amber": "yellow", "red": "bold red", "grey": "dim"}
STATUS_STYLE = {"ok": "green", "asleep": "dim", "alert": "yellow", "blinded": "bold red"}
SENSE_HEADERS = ("EDR", "Event log", "Sysmon", "Network", "DNS", "Identity")
LEGEND = "[dim]events per window: green normal, yellow low, red silenced, dim quiet[/]"


def radar_table(snapshot: RadarSnapshot, frame: Frame | None = None, title: str = "") -> Table:
    """Hosts at one frame (default: the end of the window)."""
    table = Table(title=title or None, title_justify="left")
    table.add_column("Host")
    table.add_column("Kind")
    table.add_column("Status")
    for sense in SENSE_HEADERS:
        table.add_column(sense, justify="right")
    at = {h.host_id: h for h in frame.hosts} if frame else {}
    for host in snapshot.hosts:
        state = at.get(host.host_id)
        status = state.status if state else host.status
        cells = state.cells if state else host.cells
        lights = [f"[{LIGHT_STYLE[c.light]}]{c.count}[/]" for c in cells]
        label = "BLINDED" if status == "blinded" else status
        table.add_row(host.host_id, host.kind, f"[{STATUS_STYLE[status]}]{label}[/]", *lights)
    return table
