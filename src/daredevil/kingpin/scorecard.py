"""Kingpin scorecard (BUILD_PLAN §7.4): JSON + markdown + a shields.io-style SVG badge.

Two scorecards, never mixed:

* **lab** (``docs/scorecard.*``) is built only from ``EvidenceRecord`` files that real lab runs
  wrote to ``kingpin.evidence_dir``. With no runs it honestly says "0 of 13 run in lab".
* **simulated** (``docs/scorecard-simulated.*``) replays each detection's offline proof
  fixture. Every artifact it writes is labelled "SIMULATED — fixture replay, not lab evidence".

Output is deterministic (no generation timestamp) so CI can check the committed files are
current.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal
from xml.sax.saxutils import escape

from pydantic import BaseModel, ConfigDict

from daredevil.detections.registry import Detection
from daredevil.models import EvidenceRecord

ScoreMode = Literal["lab", "simulated"]
RowStatus = Literal["detected", "missed", "not run"]
SIMULATED_LABEL = "SIMULATED — fixture replay, not lab evidence"


class ScoreRow(BaseModel):
    model_config = ConfigDict(frozen=True)

    detection_id: str
    title: str
    technique_id: str | None
    status: RowStatus
    time_to_detect_s: float | None = None
    run_id: str | None = None
    host: str | None = None
    last_run: datetime | None = None
    reverted: bool | None = None


class Scorecard(BaseModel):
    model_config = ConfigDict(frozen=True)

    mode: ScoreMode
    label: str
    total: int
    run: int
    detected: int
    median_time_to_detect_s: float | None
    last_run: datetime | None
    rows: tuple[ScoreRow, ...]

    @property
    def headline(self) -> str:
        if self.mode == "simulated":
            return f"{self.detected} of {self.total} detected in fixture replay"
        return f"{self.detected} of {self.total} detected · {self.run} of {self.total} run in lab"


def build(
    detections: Sequence[Detection],
    records: Sequence[EvidenceRecord],
    techniques: dict[str, str],
    mode: ScoreMode,
) -> Scorecard:
    """Latest record of the right mode per detection; ``techniques`` maps detection → technique."""
    latest: dict[str, EvidenceRecord] = {}
    for rec in sorted(records, key=lambda r: (r.started_at, r.run_id)):
        if rec.mode == mode:
            latest[rec.detection_id] = rec
    rows: list[ScoreRow] = []
    for det in sorted(detections, key=lambda d: d.id):
        record = latest.get(det.id)
        if record is None:
            rows.append(
                ScoreRow(
                    detection_id=det.id,
                    title=det.name,
                    technique_id=techniques.get(det.id),
                    status="not run",
                )
            )
            continue
        rows.append(
            ScoreRow(
                detection_id=det.id,
                title=det.name,
                technique_id=record.technique_id,
                status="detected" if record.detected else "missed",
                time_to_detect_s=record.time_to_detect_s,
                run_id=record.run_id,
                host=record.host,
                last_run=record.started_at if mode == "lab" else None,
                reverted=record.reverted,
            )
        )
    times = [r.time_to_detect_s for r in rows if r.time_to_detect_s is not None]
    runs = [r.last_run for r in rows if r.last_run is not None]
    return Scorecard(
        mode=mode,
        label=SIMULATED_LABEL if mode == "simulated" else "Lab evidence (Kingpin runs)",
        total=len(rows),
        run=sum(r.status != "not run" for r in rows),
        detected=sum(r.status == "detected" for r in rows),
        median_time_to_detect_s=statistics.median(times) if times else None,
        last_run=max(runs) if runs else None,
        rows=tuple(rows),
    )


def _minutes(seconds: float | None) -> str:
    return "—" if seconds is None else f"{seconds / 60:.1f} min"


def render_markdown(card: Scorecard) -> str:
    title = "Kingpin scorecard" + (" (SIMULATED)" if card.mode == "simulated" else "")
    lines = [f"# {title}", ""]
    if card.mode == "simulated":
        lines += [
            f"> **{SIMULATED_LABEL}.** Each detection's offline proof scenario was replayed "
            "through its reference implementation. Nothing ran on a lab host; the lab "
            "scorecard is [scorecard.md](scorecard.md).",
            "",
        ]
    else:
        lines += [
            "Built only from evidence that real Kingpin runs on the lab VMs wrote to "
            "[`docs/evidence/`](evidence/). A detection nobody has run in the lab is "
            '"not run", never assumed. The fixture replay is '
            "[scorecard-simulated.md](scorecard-simulated.md).",
            "",
        ]
    if card.mode == "simulated":
        timing = ["Time to detect: n/a (a fixture has no real clock)"]
    else:
        last = card.last_run.strftime("%Y-%m-%d %H:%M UTC") if card.last_run else "never"
        timing = [
            f"Median time to detect: {_minutes(card.median_time_to_detect_s)}  ",
            f"Last run: {last}",
        ]
    lines += [
        f"**{card.headline}**  ",
        *timing,
        "",
        "| Detection | Technique | Result | Time to detect | Run |",
        "|---|---|---|---|---|",
    ]
    icons = {"detected": "✅ detected", "missed": "❌ missed", "not run": "⏳ not run"}
    for row in card.rows:
        run = row.run_id or "—"
        if row.host and card.mode == "lab":
            run = f"{run} on {row.host}"
        lines.append(
            f"| {row.detection_id} {row.title} | {row.technique_id or '—'} | "
            f"{icons[row.status]} | {_minutes(row.time_to_detect_s)} | {run} |"
        )
    lines += [
        "",
        "Regenerate with `uv run daredevil kingpin scorecard"
        + (" --simulated" if card.mode == "simulated" else "")
        + "`.",
        "",
    ]
    return "\n".join(lines)


def _text_width(text: str) -> int:
    """Rough Verdana 11px width, as shields.io badges are laid out."""
    wide = sum(1 for c in text if c.isupper() or c in "mwMW%")
    return int(len(text) * 6.2 + wide * 1.3) + 10


def badge_svg(label: str, message: str, color: str) -> str:
    left, right = _text_width(label), _text_width(message)
    total = left + right
    lab, msg = escape(label), escape(message)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" '
        f'aria-label="{lab}: {msg}"><title>{lab}: {msg}</title>'
        f'<rect width="{left}" height="20" fill="#2b2b2b"/>'
        f'<rect x="{left}" width="{right}" height="20" fill="{color}"/>'
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" '
        'font-size="11">'
        f'<text x="{left / 2:.1f}" y="14">{lab}</text>'
        f'<text x="{left + right / 2:.1f}" y="14">{msg}</text></g></svg>\n'
    )


def badge(card: Scorecard) -> str:
    if card.mode == "simulated":
        return badge_svg("kingpin (simulated)", f"{card.detected}/{card.total}", "#6e6e6e")
    if card.run == 0:
        return badge_svg("kingpin lab", f"0/{card.total} run", "#9f9f9f")
    color = "#2ea44f" if card.detected == card.total else "#d73a49"
    return badge_svg("kingpin lab", f"{card.detected}/{card.total} detected", color)


def outputs(docs_dir: Path, mode: ScoreMode) -> dict[str, Path]:
    stem = "scorecard" if mode == "lab" else "scorecard-simulated"
    badge_name = "kingpin-badge.svg" if mode == "lab" else "kingpin-badge-simulated.svg"
    return {
        "json": docs_dir / f"{stem}.json",
        "md": docs_dir / f"{stem}.md",
        "svg": docs_dir / "img" / badge_name,
    }


def render(card: Scorecard) -> dict[str, str]:
    return {
        "json": card.model_dump_json(indent=2) + "\n",
        "md": render_markdown(card),
        "svg": badge(card),
    }


def write(card: Scorecard, docs_dir: Path) -> list[Path]:
    paths = outputs(docs_dir, card.mode)
    for key, text in render(card).items():
        paths[key].parent.mkdir(parents=True, exist_ok=True)
        paths[key].write_text(text, encoding="utf-8", newline="\n")
    return list(paths.values())


def stale(card: Scorecard, docs_dir: Path) -> list[Path]:
    """Committed files that differ from what ``card`` renders to."""
    paths = outputs(docs_dir, card.mode)
    return [
        paths[key]
        for key, text in render(card).items()
        if not paths[key].is_file() or paths[key].read_text(encoding="utf-8") != text
    ]
