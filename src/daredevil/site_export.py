"""Static data for the project site (``daredevil export site``).

Two parts, both regenerated on every site build so they can't drift:

- ``api/``: the Radar API's responses for the bundled demo day, fetched through the real
  FastAPI routes (so the static demo shows exactly what ``daredevil serve`` shows) with Verdict
  forced offline. The web app reads these in its static build mode.
- ``site/``: the detection catalog (from every ``detection.yaml``) and the project status (the
  scorecards and counts) that the landing page renders at build time.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from fastapi.testclient import TestClient

from daredevil import __version__, attack
from daredevil.catalog import markers, technique
from daredevil.config import Settings, detections_dir, project_root
from daredevil.detections.registry import Detection, load_detections
from daredevil.radar.api import RadarService, create_app

API_ROUTES = ("meta", "hosts", "frames", "cases", "scorecard")
REPO = "https://github.com/danielguillaumont/daredevil"


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def export_api(settings: Settings, offline: Path, out: Path) -> list[str]:
    """Dump every read-only route for the demo scenario. Returns the case IDs."""
    offline_settings = settings.model_copy(
        update={"verdict": settings.verdict.model_copy(update={"mode": "offline"})}
    )
    service = RadarService(offline_settings, offline)
    client = TestClient(create_app(offline_settings, service=service), base_url="http://127.0.0.1")

    def get(path: str) -> Any:
        response = client.get(path)
        response.raise_for_status()
        return response.json()

    for route in API_ROUTES:
        _write(out / "api" / f"{route}.json", get(f"/api/{route}"))
    cases = [c["case_id"] for c in get("/api/cases")]
    for case_id in cases:
        _write(out / "api" / "verdict" / f"{case_id}.json", get(f"/api/verdict/{case_id}"))
    return cases


def catalog_entry(d: Detection, root: Path) -> dict[str, Any]:
    folder = d.folder.relative_to(root).as_posix()
    return {
        "id": d.id,
        "name": d.name,
        "families": list(d.families),
        "modules": list(d.modules),
        "severity": d.severity,
        "attack": [{"id": t, "name": attack.name(t) or ""} for t in d.attack],
        "description": " ".join(d.description.split()),
        "data_sources": list(d.data_sources),
        "queries": {
            "sentinel": bool(d.queries.sentinel),
            "defender": bool(d.queries.defender),
            "sigma": bool(d.queries.sigma),
        },
        "kingpin": technique(d),
        "verify_in_lab": markers(d),
        "url": f"{REPO}/tree/main/{folder}",
    }


def _kind(folder: Path) -> str:
    data = yaml.safe_load((folder / "technique.yaml").read_text(encoding="utf-8")) or {}
    return str(data.get("kind", "emulation"))


def status(root: Path, detections: list[Detection]) -> dict[str, Any]:
    docs = root / "docs"
    lab = json.loads((docs / "scorecard.json").read_text(encoding="utf-8"))
    sim = json.loads((docs / "scorecard-simulated.json").read_text(encoding="utf-8"))
    techniques = sorted(
        p.parent.name for p in (root / "lab" / "emulations").glob("*/technique.yaml")
    )
    replays = [t for t in techniques if _kind(root / "lab" / "emulations" / t) == "replay"]
    return {
        "version": __version__,
        "detections": len(detections),
        "sigma": sum(1 for d in detections if d.queries.sigma),
        "defender": sum(1 for d in detections if d.queries.defender),
        "verify_in_lab": sum(markers(d) for d in detections),
        "techniques": len(techniques),
        "replays": len(replays),
        "lab": {k: lab[k] for k in ("total", "run", "detected")},
        "simulated": {k: sim[k] for k in ("total", "run", "detected")},
        "simulated_label": sim.get("label", ""),
    }


def export_site(settings: Settings, offline: Path, out: Path) -> dict[str, Any]:
    root = project_root()
    detections = load_detections(detections_dir(settings))
    cases = export_api(settings, offline, out)
    catalog = [catalog_entry(d, root) for d in detections]
    _write(out / "site" / "catalog.json", catalog)
    info = status(root, detections)
    _write(out / "site" / "status.json", info)
    return {"cases": cases, "detections": len(catalog), "status": info}
