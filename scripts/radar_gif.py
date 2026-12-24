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
# Brand and sense colours (web/src/tokens.css). They cover few pixels, so an automatic palette
# drops them unless they get swatches of their own.
ACCENTS = (
    "#e5202e", "#ff4d5a", "#c0101d", "#8b0f18", "#2fbf71", "#1d7a48", "#f2a93b", "#ff6b3d",
    "#e9e7ea", "#8b8994", "#464652", "#121218",
)  # fmt: skip


def build_palette(frames: list[Image.Image]) -> Image.Image:
    """One 256-colour palette for the whole animation: sampled frames plus the accents."""
    samples = [frames[0], frames[len(frames) // 2], frames[-1]]
    width, height = frames[0].size
    swatch = 80
    sheet = Image.new("RGB", (width, height * len(samples) + swatch))
    for i, sample in enumerate(samples):
        sheet.paste(sample, (0, i * height))
    for i, colour in enumerate(ACCENTS):
        sheet.paste(colour, (i * swatch, height * len(samples), (i + 1) * swatch, sheet.height))
    return sheet.quantize(colors=256, method=Image.Quantize.MEDIANCUT)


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
            frames.append(rgb.resize((WIDTH, height), Image.Resampling.LANCZOS))
    palette = build_palette(frames)
    frames = [frame.quantize(palette=palette, dither=Image.Dither.NONE) for frame in frames]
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
