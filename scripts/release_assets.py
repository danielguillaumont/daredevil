"""Build the release assets that every v* tag carries (used by .github/workflows/release.yml).

    uv run python scripts/release_assets.py v1.2.3 dist-release

Writes, matching what v1.0.0 shipped:

- ``daredevil-sentinel-<tag>.zip``: ``deploy/`` (Bicep, generated analytics rules, workbook,
  README) plus ``main.json`` compiled with ``az bicep build`` and the LICENSE, under a
  ``daredevil-sentinel-<tag>/`` folder.
- ``scorecard-lab.{md,json}`` (real Kingpin runs only) and ``scorecard-simulated.{md,json}``
  (fixture replay, labelled SIMULATED).

``--main-json`` takes an already compiled template instead of calling the Bicep CLI.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORECARDS = {
    "scorecard-lab.md": "docs/scorecard.md",
    "scorecard-lab.json": "docs/scorecard.json",
    "scorecard-simulated.md": "docs/scorecard-simulated.md",
    "scorecard-simulated.json": "docs/scorecard-simulated.json",
}
EPOCH = (1980, 1, 1, 0, 0, 0)  # fixed timestamps: the same tree gives the same zip


def compile_bicep(out: Path) -> None:
    subprocess.run(
        [
            shutil.which("az") or "az",
            "bicep",
            "build",
            "--file",
            str(ROOT / "deploy" / "main.bicep"),
            "--outfile",
            str(out),
        ],
        check=True,
    )


def sentinel_zip(tag: str, out_dir: Path, main_json: Path) -> Path:
    name = f"daredevil-sentinel-{tag}"
    files = sorted(p for p in (ROOT / "deploy").rglob("*") if p.is_file())
    entries = [(f"{name}/{p.relative_to(ROOT / 'deploy').as_posix()}", p) for p in files]
    entries += [(f"{name}/main.json", main_json), (f"{name}/LICENSE", ROOT / "LICENSE")]
    target = out_dir / f"{name}.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for arcname, path in sorted(entries):
            info = zipfile.ZipInfo(arcname, EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, path.read_bytes())
    return target


def build(tag: str, out_dir: Path, main_json: Path | None = None) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        compiled = main_json
        if compiled is None:
            compiled = Path(tmp) / "main.json"
            compile_bicep(compiled)
        assets = [sentinel_zip(tag, out_dir, compiled)]
    for name, source in SCORECARDS.items():
        shutil.copyfile(ROOT / source, out_dir / name)
        assets.append(out_dir / name)
    return assets


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="release tag, for example v1.2.3")
    parser.add_argument("out", type=Path, help="output folder")
    parser.add_argument("--main-json", type=Path, help="precompiled deploy/main.json")
    args = parser.parse_args()
    for asset in build(args.tag, args.out, args.main_json):
        print(asset)


if __name__ == "__main__":
    main()
