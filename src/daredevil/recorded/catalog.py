"""Pinned public recordings, their download, and the RECORDED scorecard.

Every recording is pinned by a URL at a fixed commit and a SHA-256: a download that does not
match is refused. Each entry says which detections should fire on it (``expect``). Running
the catalog hunts every recording with every detection and records three things per
recording: the expected detections that fired, the expected ones that did not, and anything
else that fired (``extra``), which on someone else's data is either a real second signal or
a false positive worth reading.
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
from collections.abc import Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from daredevil.config import Settings, detections_dir, project_root
from daredevil.detections.registry import Detection, load_detections
from daredevil.kingpin.scorecard import badge_svg
from daredevil.recorded.importers import read_recording
from daredevil.recorded.source import RecordedSource

Format = Literal["otrf", "evtx"]
ALLOWED_HOSTS = ("raw.githubusercontent.com",)


class Recording(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]*$")
    title: str
    source: str = Field(description="Who recorded it (project or author).")
    url: HttpUrl = Field(description="Pinned to a commit, never a branch.")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    licence: str
    format: Format
    attack: list[str] = Field(default_factory=list)
    expect: list[str] = Field(min_length=1, description="Detections that should fire.")
    notes: str = ""


class RecordedCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    recordings: tuple[Recording, ...]


class RecordedRow(BaseModel):
    id: str
    title: str
    source: str
    licence: str
    url: str
    events: int
    expect: list[str]
    fired: list[str]
    missed: list[str]
    extra: list[str]
    hosts: list[str]
    notes: str = ""


class RecordedScorecard(BaseModel):
    mode: Literal["recorded"] = "recorded"
    note: str = (
        "RECORDED: public recordings made by someone else, replayed offline. Not our lab, "
        "not synthetic."
    )
    recordings: int
    detections_proven: list[str]
    rows: list[RecordedRow]

    @property
    def proven(self) -> int:
        return len(self.detections_proven)


def catalog_path(settings: Settings) -> Path:
    path = settings.recorded.catalog
    return path if path.is_absolute() else project_root() / path


def load_catalog(settings: Settings) -> RecordedCatalog:
    raw = yaml.safe_load(catalog_path(settings).read_text(encoding="utf-8"))
    catalog = RecordedCatalog.model_validate(raw)
    ids = [r.id for r in catalog.recordings]
    if len(ids) != len(set(ids)):
        raise ValueError("recording ids must be unique")
    for rec in catalog.recordings:
        if rec.url.host not in ALLOWED_HOSTS:
            raise ValueError(f"{rec.id}: downloads only from {', '.join(ALLOWED_HOSTS)}")
        if any(part in str(rec.url) for part in ("/main/", "/master/", "/refs/heads/")):
            raise ValueError(f"{rec.id}: pin the URL to a commit, not a branch")
    return catalog


def cache_dir(settings: Settings) -> Path:
    return settings.recorded.cache_dir.expanduser()


def cached_path(settings: Settings, rec: Recording) -> Path:
    suffix = Path(rec.url.path or "").name
    return cache_dir(settings) / f"{rec.sha256[:16]}-{suffix}"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


Downloader = Callable[[str, int], bytes]


def http_get(url: str, timeout_s: int) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("recordings are fetched over HTTPS only")
    request = urllib.request.Request(url, headers={"User-Agent": "daredevil-recorded"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
        return bytes(response.read())


def fetch(settings: Settings, rec: Recording, download: Downloader = http_get) -> tuple[Path, bool]:
    """The recording on disk, downloading it if needed. Returns (path, downloaded)."""
    path = cached_path(settings, rec)
    if path.exists() and sha256_of(path) == rec.sha256:
        return path, False
    data = download(str(rec.url), settings.recorded.timeout_s)
    got = hashlib.sha256(data).hexdigest()
    if got != rec.sha256:
        raise ValueError(f"{rec.id}: SHA-256 {got} does not match the pinned {rec.sha256}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".part")
    tmp.write_bytes(data)
    tmp.replace(path)
    return path, True


def hunt_recording(
    settings: Settings, rec: Recording, path: Path, detections: Sequence[Detection]
) -> RecordedRow:
    from daredevil.detections.runner import run_detections

    events = read_recording(path, rec.format)
    source = RecordedSource(rec.id, events)
    start, end = source.time_range()
    # Look back a day so detections that read "before" (new tag, restart grace) have context.
    result = run_detections(source, settings, detections, start - timedelta(days=1), end)
    fired = sorted({f.detection_id for f in result.findings})
    return RecordedRow(
        id=rec.id,
        title=rec.title,
        source=rec.source,
        licence=rec.licence,
        url=str(rec.url),
        events=len(events),
        expect=sorted(rec.expect),
        fired=sorted(set(fired) & set(rec.expect)),
        missed=sorted(set(rec.expect) - set(fired)),
        extra=sorted(set(fired) - set(rec.expect)),
        hosts=sorted({f.host_id for f in result.findings}),
        notes=rec.notes,
    )


def build(settings: Settings, download: Downloader = http_get) -> RecordedScorecard:
    catalog = load_catalog(settings)
    detections = load_detections(detections_dir(settings))
    rows = []
    for rec in catalog.recordings:
        path, _ = fetch(settings, rec, download)
        rows.append(hunt_recording(settings, rec, path, detections))
    proven = sorted({d for row in rows for d in row.fired})
    return RecordedScorecard(recordings=len(rows), detections_proven=proven, rows=rows)


# --- output -------------------------------------------------------------------------------


def outputs(docs_dir: Path) -> dict[str, Path]:
    return {
        "json": docs_dir / "scorecard-recorded.json",
        "md": docs_dir / "scorecard-recorded.md",
        "svg": docs_dir / "img" / "kingpin-badge-recorded.svg",
    }


def render_markdown(card: RecordedScorecard, total_detections: int) -> str:
    lines = [
        "# Recorded scorecard",
        "",
        f"> **{card.note}**",
        "",
        "Generated by `daredevil recorded run`. Each recording is pinned by URL and SHA-256 in",
        "[`recorded/catalog.yaml`](../recorded/catalog.yaml) and downloaded on demand; none is",
        "stored in this repository.",
        "",
        f"**{card.proven} of {total_detections} detections fire on recordings made by someone "
        f"else** ({card.recordings} recordings).",
        "",
        "| Recording | Source | Events | Expected | Fired | Missed | Also fired |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in card.rows:
        lines.append(
            f"| [{row.title}]({row.url}) | {row.source} ({row.licence}) | {row.events} | "
            f"{', '.join(row.expect)} | {', '.join(row.fired) or '—'} | "
            f"{', '.join(row.missed) or '—'} | {', '.join(row.extra) or '—'} |"
        )
    lines += [
        "",
        '"Also fired" is a detection that was not expected on that recording. On someone',
        "else's data it is either a real second signal (the recording does more than its title",
        "says) or a false positive. Notes from the catalog:",
        "",
    ]
    lines += [f"- **{row.id}**: {row.notes}" for row in card.rows if row.notes]
    lines.append("")
    return "\n".join(lines)


def badge(card: RecordedScorecard, total_detections: int) -> str:
    color = "#1f6feb" if card.proven else "#9f9f9f"
    return badge_svg("recorded", f"{card.proven}/{total_detections} fire", color)


def render(card: RecordedScorecard, total_detections: int) -> dict[str, str]:
    data = json.loads(card.model_dump_json())
    data["total_detections"] = total_detections
    return {
        "json": json.dumps(data, indent=2) + "\n",
        "md": render_markdown(card, total_detections),
        "svg": badge(card, total_detections),
    }


def write(card: RecordedScorecard, docs_dir: Path, total_detections: int) -> list[Path]:
    paths = outputs(docs_dir)
    texts = render(card, total_detections)
    for key, path in paths.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(texts[key], encoding="utf-8", newline="\n")
    return list(paths.values())


def stale(card: RecordedScorecard, docs_dir: Path, total_detections: int) -> list[Path]:
    texts = render(card, total_detections)
    return [
        path
        for key, path in outputs(docs_dir).items()
        if not path.exists() or path.read_text(encoding="utf-8") != texts[key]
    ]


def check_committed(
    card: RecordedScorecard, catalog: RecordedCatalog, docs_dir: Path, settings: Settings
) -> list[str]:
    """Offline consistency checks on a committed scorecard (no download needed)."""
    problems = []
    want = [r.id for r in catalog.recordings]
    got = [r.id for r in card.rows]
    if want != got:
        problems.append(f"recordings {got} do not match the catalog {want}; run `recorded run`")
    expect = {r.id: sorted(r.expect) for r in catalog.recordings}
    for row in card.rows:
        if row.id in expect and row.expect != expect[row.id]:
            problems.append(f"{row.id}: expectations changed; run `recorded run`")
    total = len(load_detections(detections_dir(settings)))
    problems += [
        f"{path.name} does not match the committed JSON" for path in stale(card, docs_dir, total)
    ]
    return problems


def committed(docs_dir: Path) -> RecordedScorecard | None:
    """The scorecard last written to docs/, for offline checks without a download."""
    path = outputs(docs_dir)["json"]
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("total_detections", None)
    return RecordedScorecard.model_validate(data)
