"""scripts/release_assets.py builds the same assets v1.0.0 shipped by hand."""

import importlib.util
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "release_assets", ROOT / "scripts" / "release_assets.py"
)
assert spec is not None
assert spec.loader is not None
release_assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_assets)


def test_assets_match_the_v1_layout(tmp_path: Path) -> None:
    main_json = tmp_path / "main.json"
    main_json.write_text("{}", encoding="utf-8")
    assets = release_assets.build("v9.9.9", tmp_path / "out", main_json)
    names = sorted(a.name for a in assets)
    assert names == [
        "daredevil-sentinel-v9.9.9.zip",
        "scorecard-lab.json",
        "scorecard-lab.md",
        "scorecard-simulated.json",
        "scorecard-simulated.md",
    ]
    with zipfile.ZipFile(tmp_path / "out" / "daredevil-sentinel-v9.9.9.zip") as z:
        files = set(z.namelist())
    prefix = "daredevil-sentinel-v9.9.9/"
    for required in (
        "main.bicep",
        "main.json",
        "LICENSE",
        "README.md",
        "rules/analytics-rules.bicep",
    ):
        assert prefix + required in files
    assert all(f.startswith(prefix) for f in files)
    lab = json.loads((tmp_path / "out" / "scorecard-lab.json").read_text(encoding="utf-8"))
    assert lab["mode"] == "lab"


def test_zip_is_reproducible(tmp_path: Path) -> None:
    main_json = tmp_path / "main.json"
    main_json.write_text("{}", encoding="utf-8")
    a = release_assets.build("v1", tmp_path / "a", main_json)[0].read_bytes()
    b = release_assets.build("v1", tmp_path / "b", main_json)[0].read_bytes()
    assert a == b
