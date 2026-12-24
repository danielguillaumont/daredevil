"""``daredevil export site``: the static demo data and the site's catalog and status."""

import json
from pathlib import Path

import pytest

from daredevil.config import Settings
from daredevil.radar.api import default_offline
from daredevil.site_export import export_site


@pytest.fixture(scope="module")
def exported(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("site-data")
    settings = Settings(verdict={"mode": "live"})  # the export must force offline anyway
    export_site(settings, default_offline(settings), out)
    return out


def load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def test_api_responses_for_the_demo_day(exported: Path) -> None:
    meta = load(exported / "api" / "meta.json")
    assert isinstance(meta, dict)
    assert meta["simulated"] is True
    frames = load(exported / "api" / "frames.json")
    assert isinstance(frames, dict)
    assert len(frames["frames"]) == 96
    cases = load(exported / "api" / "cases.json")
    assert isinstance(cases, list)
    assert len(cases) == 1
    verdict = load(exported / "api" / "verdict" / f"{cases[0]['case_id']}.json")
    assert isinstance(verdict, dict)
    assert verdict["generated_by"] == "offline-fixture"  # never a model call
    assert verdict["simulated"] is True


def test_catalog_and_status_come_from_the_repo(exported: Path) -> None:
    catalog = load(exported / "site" / "catalog.json")
    assert isinstance(catalog, list)
    ids = [d["id"] for d in catalog]
    assert ids == sorted(ids)
    assert ids[:13] == [f"DD-{i:03d}" for i in range(1, 14)]
    dd001 = catalog[0]
    assert dd001["attack"][0] == {"id": "T1685", "name": dd001["attack"][0]["name"]}
    assert dd001["url"].endswith("/tree/main/detections/DD-001-blinded-host")
    status = load(exported / "site" / "status.json")
    assert isinstance(status, dict)
    committed = json.loads((Path(__file__).parents[2] / "docs" / "scorecard.json").read_text())
    assert status["lab"] == {
        "total": len(ids),
        "run": committed["run"],
        "detected": committed["detected"],
    }
    assert status["simulated_label"].startswith("SIMULATED")
