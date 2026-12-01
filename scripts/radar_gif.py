"""Assemble docs/img/radar-demo.gif from the Playwright frames in web/test-results/gif/.

    cd web && npm run build && RADAR_GIF=1 npx playwright test -g "gif frames"
    uv run --with pillow python scripts/radar_gif.py

Pillow is used only here, so it is not a project dependency.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
FRAMES = ROOT / "web" / "test-results" / "gif"
OUT = ROOT / "docs" / "img" / "radar-demo.gif"
WIDTH = 960
FRAME_MS = 180


def main() -> int:
    paths = sorted(FRAMES.glob("*.png"))
    if not paths:
        print(f"no frames in {FRAMES}", file=sys.stderr)
        return 1
    frames = []
    for path in paths:
        with Image.open(path) as img:
            rgb = img.convert("RGB")
            height = round(rgb.height * WIDTH / rgb.width)
            small = rgb.resize((WIDTH, height), Image.Resampling.LANCZOS)
            frames.append(small.quantize(colors=96, method=Image.Quantize.MEDIANCUT))
    durations = [FRAME_MS] * len(frames)
    durations[-1] = 2500
    frames[0].save(
        OUT,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=1,
    )
    print(f"{OUT.relative_to(ROOT)}: {len(frames)} frames, {OUT.stat().st_size // 1024} KiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
