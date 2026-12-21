# Daredevil brand

One identity for the repository, the project site and the Radar app, so they read as one
product.

## Concept: sonar

Daredevil detects attacks by listening for what has gone quiet. The mark is a sonar display:
concentric rings, a radar sweep, and **one ring gone dark**. That dark ring is the sense that
fell silent while the others kept answering. The red is the same signal red the Radar app uses
for a blinded host.

The identity is original. It uses no comic-book logos, no "DD" monogram, no character art or
likeness, and no comic-style lettering. The name is the only link
([ADR 0004](../decisions/0004-name.md)).

## Assets

| File | Use |
|---|---|
| [`logo-mark.svg`](logo-mark.svg) | The mark on a transparent background. Works on dark and light. |
| [`logo-tile.svg`](logo-tile.svg) | The mark on a dark rounded tile: app icons and avatars. |
| [`wordmark-dark.svg`](wordmark-dark.svg) / [`wordmark-light.svg`](wordmark-light.svg) | The mark plus "DAREDEVIL", for dark and light backgrounds. |
| [`banner-dark.svg`](banner-dark.svg) / [`banner-light.svg`](banner-light.svg) | The wordmark plus the tagline, for the README header. |
| [`social-preview.png`](social-preview.png) | The 1280×640 GitHub social preview and OpenGraph image. Source: [`social-preview.html`](social-preview.html). |
| `web/public/favicon.svg`, `favicon.ico` (16/32/48), `apple-touch-icon.png` (180), `icon-192.png`, `icon-512.png` | The favicon set, shared by the app and the site. |

Everything above is generated: `uv run --with fonttools --with brotli --with pillow python
scripts/build_brand.py` (after `npm ci --prefix web` and `npx playwright install chromium`).
Change the geometry or the tokens, then regenerate. Don't edit the outputs by hand. The
wordmark letters are converted to paths, so the SVGs look the same with or without the
fonts installed.

## The flatline (project site)

The site's own motif. Each sense is drawn as a row of telemetry bars; where a sense falls
silent the bars stop and a flat line takes over: **red** when only the EDR went quiet
(blinded), **grey** when everything did (asleep). It appears in the hero's sense monitor, the
kicker glyph and the closing line. The bars are illustration, not data, and the page says so.

## Colour

The tokens live in [`web/src/tokens.css`](../../web/src/tokens.css), the single source.
[`tokens.json`](tokens.json) is generated from it, and a test checks that they match.

| Token | Value | Use |
|---|---|---|
| `--bg` | `#09090c` | Page background |
| `--panel` / `--panel-2` / `--panel-3` | `#121218` / `#181820` / `#22222a` | Cards and raised surfaces |
| `--line` | `#26262f` | Borders and dividers |
| `--text` | `#e9e7ea` | Body text (16.2:1 on `--bg`) |
| `--bone` | `#f3eee6` | Display headings on the project site |
| `--muted` | `#8b8994` | Secondary text (5.8:1 on `--bg`) |
| `--red` | `#e5202e` | **Signal red**, the accent. Use it for what demands attention (a blinded host, the key word in a headline, a primary action), not for decoration. |
| `--red-text` | `#ff4d5a` | Red **small text** and links. `--red` is 4.3:1 on `--bg`, which is enough only for large text (24px, or 18.7px bold) and for shapes. |
| `--red-on-light` | `#c0101d` | Red text on light backgrounds (6.3:1 on white) |
| `--green` / `--amber` / `--grey` | `#2fbf71` / `#f2a93b` / `#464652` | Sense lights: at baseline, below baseline, quiet or asleep |
| `--sev-*` | critical `#ff2d3d`, high `#ff6b3d`, medium `#f2a93b`, low `#8bb3ff` | Severity |

The palette is dark-first, because analysts live in dark consoles. The light variants exist
only for places we don't control (light-mode GitHub, print).

## Type

| Role | Font | Licence |
|---|---|---|
| Display headings on the project site (`--font-display`), in `--bone` with the key phrase in `--red` | [Bricolage Grotesque](https://fontsource.org/fonts/bricolage-grotesque) (variable, optical size) | SIL OFL 1.1 |
| Interface, headings, body | [Inter](https://rsms.me/inter/) (variable), wordmark at weight 700 with +0.12em tracking | SIL OFL 1.1 |
| Code, KQL, times, numbers | [JetBrains Mono](https://www.jetbrains.com/lp/mono/) (variable) | SIL OFL 1.1 |

Both are self-hosted from `@fontsource-variable/*`, with no third-party font requests.

## Voice

Plain and exact. Say what was proven and how, and label anything simulated: **SIMULATED —
fixture replay, not lab evidence**. No hype, no "military-grade", no superhero puns.

## Don't

- Recolour the mark, or put a second accent colour beside the red.
- Add a "DD" monogram, a mask, horns, a billy club or any comic-book reference.
- Put the mark on a busy photo, or on a mid-grey background that swallows the dark ring.
- Stretch, rotate or outline the wordmark.
