"""`daredevil demo`: the BUILD_PLAN §11 story, offline, from the bundled demo fixture.

1. Radar: three lab hosts, every sense green.
2. A laptop goes to sleep: every sense goes quiet together, and nothing fires.
3. KP-SILENCE-WFP (replayed) cuts WIN11-LAB-02's EDR off with WFP filters: DD-003 fires.
4. DD-001: the EDR is silent while the event log, Sysmon, network, DNS and identity still see
   the host. The host is blinded; the laptop is merely asleep.
5. Verdict case file: timeline, disagreeing senses, ATT&CK, containment through network and
   identity controls.
6. Scorecard: the fixture replay (SIMULATED) next to the honest lab count.

Every beat is derived from the data (frames, marks, case file), never hard-coded, so the
story fails loudly if a detection regresses. Everything is labelled SIMULATED.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule

from daredevil.config import project_root
from daredevil.kingpin.scorecard import SIMULATED_LABEL
from daredevil.models import CaseFile
from daredevil.radar.state import Frame, RadarSnapshot
from daredevil.radar.text import LEGEND, radar_table

SEVERITY_STYLE = {
    "info": "dim",
    "low": "cyan",
    "medium": "yellow",
    "high": "red",
    "critical": "bold white on red",
}
STATE_STYLE = {"silent": "bold red", "degraded": "yellow", "active": "green", "unknown": "dim"}


class DemoError(RuntimeError):
    """The demo data no longer tells the story (a detection or the fixture regressed)."""


class Beats(BaseModel):
    """The moments of the story, found in the snapshot."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    calm: Frame
    asleep: Frame | None
    attack: datetime
    blinded: Frame
    victim: str
    sleeper: str | None
    case_id: str


def _first(frames: tuple[Frame, ...], test: Callable[[Frame], bool]) -> Frame | None:
    return next((f for f in frames if test(f)), None)


def _statuses(frame: Frame) -> dict[str, str]:
    return {h.host_id: h.status for h in frame.hosts}


def find_beats(snapshot: RadarSnapshot) -> Beats:
    if not snapshot.marks:
        raise DemoError("no detection fired on the demo data")
    first_mark = min(snapshot.marks, key=lambda m: m.t)
    blinded = _first(snapshot.frames, lambda f: "blinded" in _statuses(f).values())
    if blinded is None:
        raise DemoError("no host is ever blinded in the demo data")
    victim = next(h.host_id for h in blinded.hosts if h.status == "blinded")
    before = [f for f in snapshot.frames if f.t < first_mark.t]
    # The last moment before the attack when every host was normal.
    calm_frames = [f for f in before if all(s == "ok" for s in _statuses(f).values())]
    if not calm_frames:
        raise DemoError("no calm moment before the first detection")
    calm = calm_frames[-1]
    asleep = _first(
        tuple(before),
        lambda f: f.t > calm.t and "asleep" in _statuses(f).values(),
    )
    sleeper = next(h.host_id for h in asleep.hosts if h.status == "asleep") if asleep else None
    case = next((c for c in snapshot.cases if c.host_id == victim), None)
    if case is None:
        raise DemoError(f"no case for the blinded host {victim}")
    return Beats(
        calm=calm,
        asleep=asleep,
        attack=first_mark.t,
        blinded=blinded,
        victim=victim,
        sleeper=sleeper,
        case_id=case.case_id,
    )


def load_scorecards(docs: Path | None = None) -> dict[str, Any]:
    from daredevil.radar.api import load_scorecards as _load

    return _load(docs or project_root() / "docs")


def run(
    console: Console,
    snapshot: RadarSnapshot,
    case_file: CaseFile,
    scorecards: dict[str, Any],
    *,
    pace: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
) -> Beats:
    """Print the story. ``pace`` seconds between beats (0 for CI and fresh-clone checks)."""
    beats = find_beats(snapshot)

    def beat(step: int, when: datetime | None, title: str) -> None:
        if pace and step > 1:
            sleep(pace)
        clock = f"{when:%H:%M} UTC  " if when else ""
        console.print()
        console.print(Rule(f"[bold]{step}. {clock}{title}[/]", align="left", style="red"))

    console.print(
        Panel.fit(
            "[bold]DAREDEVIL[/]  silence is a signal\n"
            f"[yellow]{SIMULATED_LABEL}[/]\n"
            f"[dim]{snapshot.description.strip()}[/]",
            border_style="red",
        )
    )

    beat(1, beats.calm.t, "Radar: every host, every sense")
    console.print(radar_table(snapshot, beats.calm))
    console.print(LEGEND)

    step = 2
    if beats.asleep and beats.sleeper:
        beat(step, beats.asleep.t, f"{beats.sleeper} goes to sleep")
        console.print(radar_table(snapshot, beats.asleep))
        console.print(
            f"Every sense on {beats.sleeper} went quiet [italic]together[/]. Silence that all "
            "the senses agree on is a sleeping machine: [green]no alert[/]."
        )
        step += 1

    beat(step, beats.attack, f"Kingpin KP-SILENCE-WFP on {beats.victim} (replayed)")
    console.print(
        "WFP block filters cut the Defender for Endpoint processes off the network. The sensor "
        "keeps running but cannot report, so the EDR console sees a device that simply stopped "
        "talking."
    )
    for m in sorted(snapshot.marks, key=lambda m: m.t):
        if m.host_id == beats.victim and m.t <= beats.attack:
            style = SEVERITY_STYLE[m.severity]
            console.print(f"  [{style}]{m.severity}[/] {m.detection_id} {escape(m.title)}")
    step += 1

    beat(step, beats.blinded.t, f"{beats.victim} is blinded")
    for m in sorted(snapshot.marks, key=lambda m: m.t):
        if m.host_id == beats.victim and beats.attack < m.t <= beats.blinded.t:
            style = SEVERITY_STYLE[m.severity]
            console.print(
                f"  {m.t:%H:%M} [{style}]{m.severity}[/] {m.detection_id} {escape(m.title)}"
            )
    console.print(radar_table(snapshot, beats.blinded))
    if beats.sleeper:
        console.print(
            f"Same silence on the EDR column, opposite meaning: {beats.sleeper} is asleep, "
            f"{beats.victim} is [bold red]blinded[/] because its other senses still see it work."
        )
    step += 1

    beat(step, None, f"Verdict case file {case_file.case_id}")
    console.print(f"[bold]{escape(case_file.headline)}[/]")
    console.print(
        f"[dim]severity {case_file.severity} · confidence {case_file.confidence:.0%} · "
        f"ATT&CK {', '.join(case_file.attack)} · by {case_file.generated_by}[/]"
    )
    for s in case_file.senses:
        console.print(f"  [{STATE_STYLE[s.state]}]{s.state:>8}[/]  {escape(s.detail)}")
    console.print("[bold]Recommended containment[/] [dim](recommendations only)[/]")
    for i, item in enumerate(case_file.containment, 1):
        console.print(f"  {i}. {escape(item.replace('`', ''))}")
    step += 1

    beat(step, None, "Scorecard")
    sim, lab = scorecards.get("simulated"), scorecards.get("lab")
    if sim:
        console.print(
            f"  [yellow]{sim['detected']} of {sim['total']} detected[/] in fixture replay "
            f"([yellow]{SIMULATED_LABEL}[/])"
        )
    if lab:
        console.print(
            f"  {lab['run']} of {lab['total']} run in the lab, {lab['detected']} detected "
            "[dim](lab evidence: docs/scorecard.md)[/]"
        )

    console.print()
    console.print(
        "[bold]Next:[/] [cyan]uv run daredevil serve[/] and open http://127.0.0.1:8000 for the "
        "Radar view (build it once with [cyan]cd web && npm ci && npm run build[/])."
    )
    return beats
