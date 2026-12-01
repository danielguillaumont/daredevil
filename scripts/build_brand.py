"""Build the Daredevil brand assets from one geometry and the design tokens.

    uv run --with fonttools --with brotli --with pillow python scripts/build_brand.py

Writes docs/brand/*.svg, docs/brand/tokens.json, docs/brand/social-preview.png and the
favicon set in web/public/. Text in the SVGs is converted to paths (Inter, from the
self-hosted @fontsource package in web/node_modules), so they render the same everywhere.
PNGs are rendered by Playwright's Chromium (web/scripts/render-brand.mjs); run
`npm ci --prefix web` and `npx playwright install chromium` first.

The mark is original: concentric sonar rings, a radar sweep, and one ring gone dark.
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import sys
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "docs" / "brand"
PUBLIC = ROOT / "web" / "public"
FONTS = ROOT / "web" / "node_modules" / "@fontsource-variable"
TOKENS_CSS = ROOT / "web" / "src" / "tokens.css"


def tokens() -> dict[str, str]:
    css = TOKENS_CSS.read_text(encoding="utf-8")
    return dict(re.findall(r"--([\w-]+):\s*([^;]+);", css))


T = tokens()
RED, GREY, BG, TEXT = T["red"], T["grey"], T["bg"], T["text"]


# --- the mark --------------------------------------------------------------------------------
def mark(x: float = 0, y: float = 0, size: float = 64, *, uid: str = "m") -> str:
    """The mark in a size x size box at (x, y). Drawn on a 64-unit grid."""
    s = size / 64
    a = math.radians(-150)
    tx, ty = 32 + 27 * math.cos(a), 32 + 27 * math.sin(a)
    return f"""<g transform="translate({x:g} {y:g}) scale({s:g})">
  <defs><linearGradient id="{uid}-sweep" gradientUnits="userSpaceOnUse"
      x1="32" y1="6" x2="10" y2="22">
    <stop offset="0" stop-color="{RED}" stop-opacity="0.55"/>
    <stop offset="1" stop-color="{RED}" stop-opacity="0"/>
  </linearGradient></defs>
  <path d="M32 32 L32 5 A27 27 0 0 0 {tx:.2f} {ty:.2f} Z" fill="url(#{uid}-sweep)"/>
  <circle cx="32" cy="32" r="27" fill="none" stroke="{RED}" stroke-width="3"/>
  <circle cx="32" cy="32" r="18" fill="none" stroke="{GREY}" stroke-width="3"/>
  <circle cx="32" cy="32" r="9" fill="none" stroke="{RED}" stroke-width="3"/>
  <path d="M32 32 L32 5" stroke="{RED}" stroke-width="2.5" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="3.2" fill="{RED}"/>
</g>"""


def svg(width: float, height: float, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" '
        f'width="{width:g}" height="{height:g}" role="img" aria-label="{title}">\n'
        f"<title>{title}</title>\n{body}\n</svg>\n"
    )


# --- text as paths ---------------------------------------------------------------------------
def font(family: str, weight: int) -> TTFont:
    path = FONTS / family / "files" / f"{family}-latin-wght-normal.woff2"
    if not path.is_file():
        sys.exit(f"missing {path}: run `npm ci --prefix web` first")
    return instantiateVariableFont(TTFont(path), {"wght": weight})


def text_paths(
    f: TTFont,
    runs: list[tuple[str, str]],
    x: float,
    baseline: float,
    size: float,
    tracking: float = 0.0,
) -> tuple[str, float]:
    """Each run is (text, fill). Returns SVG paths and the end x."""
    scale = size / f["head"].unitsPerEm
    cmap, glyphs, hmtx = f.getBestCmap(), f.getGlyphSet(), f["hmtx"]
    out = []
    for text, fill in runs:
        pen = SVGPathPen(glyphs)
        for ch in text:
            name = cmap[ord(ch)]
            glyphs[name].draw(TransformPen(pen, (scale, 0, 0, -scale, x, baseline)))
            x += hmtx[name][0] * scale + tracking * size
        out.append(f'<path fill="{fill}" d="{pen.getCommands()}"/>')
    return "\n".join(out), x - tracking * size


# --- assets ----------------------------------------------------------------------------------
def wordmark(f: TTFont, dare: str, devil: str, title: str) -> str:
    paths, end = text_paths(f, [("DARE", dare), ("DEVIL", devil)], 84, 45, 38, tracking=0.12)
    return svg(math.ceil(end + 4), 64, mark(uid="w") + "\n" + paths, title)


def banner(f: TTFont, mono: TTFont, dare: str, devil: str, tag: str, title: str) -> str:
    paths, end = text_paths(f, [("DARE", dare), ("DEVIL", devil)], 112, 62, 54, tracking=0.12)
    line, end2 = text_paths(mono, [("Silence is a signal.", tag)], 116, 104, 20)
    return svg(
        math.ceil(max(end, end2) + 8),
        124,
        mark(8, 14, 88, uid="b") + "\n" + paths + "\n" + line,
        title,
    )


def tile(size: int = 64) -> str:
    body = f'<rect width="64" height="64" rx="14" fill="{BG}"/>\n' + mark(4, 4, 56, uid="t")
    return svg(64, 64, body, "Daredevil").replace(
        'width="64" height="64" role', f'width="{size}" height="{size}" role'
    )


def main() -> None:
    BRAND.mkdir(parents=True, exist_ok=True)
    (ROOT / "web" / "src" / "assets").mkdir(exist_ok=True)
    inter, mono = font("inter", 700), font("jetbrains-mono", 500)
    light_text, red_light = "#16161c", T["red-on-light"]
    files = {
        BRAND / "logo-mark.svg": svg(64, 64, mark(), "Daredevil"),
        BRAND / "logo-tile.svg": tile(),
        BRAND / "wordmark-dark.svg": wordmark(inter, TEXT, RED, "Daredevil"),
        BRAND / "wordmark-light.svg": wordmark(inter, light_text, red_light, "Daredevil"),
        BRAND / "banner-dark.svg": banner(
            inter, mono, TEXT, RED, T["muted"], "Daredevil: silence is a signal"
        ),
        BRAND / "banner-light.svg": banner(
            inter, mono, light_text, red_light, "#5b5966", "Daredevil: silence is a signal"
        ),
        PUBLIC / "favicon.svg": tile(),
        ROOT / "web" / "src" / "assets" / "logo-mark.svg": svg(64, 64, mark(), "Daredevil"),
        BRAND / "tokens.json": json.dumps(T, indent=2) + "\n",
    }
    for path, content in files.items():
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(ROOT)}")

    jobs = [
        {"svg": str(BRAND / "logo-tile.svg"), "size": n, "out": str(out)}
        for n, out in [
            (16, BRAND / "favicon-16.png"),
            (32, BRAND / "favicon-32.png"),
            (48, BRAND / "favicon-48.png"),
            (180, PUBLIC / "apple-touch-icon.png"),
            (192, PUBLIC / "icon-192.png"),
            (512, PUBLIC / "icon-512.png"),
        ]
    ]
    jobs.append(
        {
            "html": str(BRAND / "social-preview.html"),
            "width": 1280,
            "height": 640,
            "out": str(BRAND / "social-preview.png"),
        }
    )
    job_file = BRAND / ".render-jobs.json"
    job_file.write_text(json.dumps(jobs), encoding="utf-8")
    try:
        subprocess.run(
            ["node", "scripts/render-brand.mjs", str(job_file)], check=True, cwd=ROOT / "web"
        )
    finally:
        job_file.unlink()

    from PIL import Image

    images = [Image.open(BRAND / f"favicon-{n}.png").convert("RGBA") for n in (16, 32, 48)]
    images[2].save(
        PUBLIC / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)], append_images=images[:2]
    )
    for n in (16, 32, 48):
        (BRAND / f"favicon-{n}.png").unlink()
    (PUBLIC / "social-preview.png").write_bytes((BRAND / "social-preview.png").read_bytes())
    print("wrote favicon.ico, PNG icons and social-preview.png")


if __name__ == "__main__":
    main()
