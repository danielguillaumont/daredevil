# 0013: Project site is a second Vite build of `web/`, fed by exported fixture data

- Status: accepted
- Date: 2026-12-01

## Context

Daredevil needs a public page that explains the project and lets a visitor try it without
installing anything: the landing page, plus the Radar demo running in the browser. GitHub Pages
serves static files only, so the demo can't call `daredevil serve`. The site must also not
drift from the repository: the detection catalog, the status numbers and the demo have to match
what the code produces.

Options considered:

1. **A separate `site/` project** (Astro, Jekyll or plain HTML) with a copy of the Radar app.
   This means a second toolchain and a second copy of the UI to keep in sync.
2. **A Jekyll site from `docs/`.** It can't run the React app, and it would mix published pages
   with internal notes.
3. **A second Vite build of `web/`** with a multi-page config: the landing page and a demo page
   that mounts the same React entry point (`src/main.tsx`) as the app.

## Decision

Option 3.

- `web/vite.site.config.ts` builds `web/site/index.html` (landing) and `web/site/demo/index.html`
  (demo) into `web/dist-site/`, with base `/daredevil/`. The app build (`vite.config.ts`, served
  by `daredevil serve`) is unchanged.
- `uv run daredevil export site` writes `web/.site-data/` (gitignored):
  - `api/*.json` and `api/verdict/<case>.json`: the Radar API's responses for the bundled demo
    day, fetched through the **real FastAPI routes** with a test client. Verdict is forced
    offline, so a build never calls a model, even with a key in the environment.
  - `site/catalog.json` (every `detection.yaml`) and `site/status.json` (scorecards and counts).
- The site build sets `VITE_RADAR_STATIC=1`. In that mode `web/src/api.ts` fetches
  `<base>demo/api/<route>.json` instead of `/api/<route>`, and the app shows a persistent
  "Demo — synthetic fixture data" banner. The SIMULATED label stays where it was.
- The landing page has no framework. A Vite plugin renders the catalog, the per-family coverage
  and the status cards into the HTML at build time, so the page is static, indexable and works
  without JavaScript. Only fonts, tokens, CSS and a small copy-button script are loaded.
- `.github/workflows/pages.yml` exports, builds and deploys on every push to `main`. CI builds
  the site on every pull request, runs a Playwright smoke test against `vite preview`, and runs
  Lighthouse (median of three runs). The landing page is gated at 90 in every category. The demo
  page is reported but not gated: it is the full D3 app with continuous animation, and its
  performance score depends on the runner. After each deploy, Pages runs Lighthouse again
  against the live site (report only).

## Consequences

- One UI codebase: a change to the Radar app shows up in the demo on the next deploy.
- The catalog, status numbers and demo data are regenerated on every build and can't go stale.
  A detection added to `detections/` appears on the site without editing the page.
- Building the site needs Python (`uv`) as well as Node, because the data comes from the real
  code. CI and the Pages workflow install both.
- The demo is a replay of fixture data. It can't show anything live, and it is labelled that way
  everywhere.

## Screenshots (live site)

![Landing page](../img/site-landing.png)

![Live demo: WIN11-LAB-02 blinded at 15:00, with the synthetic-data banner](../img/site-demo.png)

Captured from the deployed site with `SITE_BASE_URL=https://danielguillaumont.github.io/daredevil/ SITE_SHOTS=1 npm run test:site`.
