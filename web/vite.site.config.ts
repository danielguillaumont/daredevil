import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// The project site (GitHub Pages): the landing page at /daredevil/ and the static Radar demo at
// /daredevil/demo/, built from the same React app as `daredevil serve` (ADR 0013).
// Data comes from `uv run daredevil export site` (web/.site-data/), so the catalog, the status
// numbers and the demo can't drift from the repo.
const BASE = "/daredevil/";
const SITE_URL = `https://danielguillaumont.github.io${BASE}`;
const DATA = resolve(import.meta.dirname, ".site-data");

// The Radar app reads the exported JSON instead of the FastAPI routes.
process.env.VITE_RADAR_STATIC = "1";

type Detection = {
  id: string;
  name: string;
  families: string[];
  modules: string[];
  severity: string;
  attack: { id: string; name: string }[];
  description: string;
  queries: { sentinel: boolean; defender: boolean; sigma: boolean };
  kingpin: string;
  verify_in_lab: number;
  url: string;
};

type Status = {
  version: string;
  detections: number;
  sigma: number;
  defender: number;
  verify_in_lab: number;
  techniques: number;
  replays: number;
  lab: { total: number; run: number; detected: number };
  simulated: { total: number; run: number; detected: number };
  simulated_label: string;
};

function readData<T>(name: string): T {
  const file = join(DATA, "site", name);
  if (!existsSync(file)) {
    throw new Error(`${file} is missing: run \`uv run daredevil export site\` first.`);
  }
  return JSON.parse(readFileSync(file, "utf-8")) as T;
}

const esc = (s: string | number): string =>
  String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const title = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1);

function catalogHtml(catalog: Detection[]): string {
  return catalog
    .map((d) => {
      const queries = [
        d.queries.sentinel && "Sentinel KQL",
        d.queries.defender && "Defender KQL",
        d.queries.sigma && "Sigma",
      ].filter(Boolean);
      const attack = d.attack
        .map((t) => `<abbr title="${esc(t.name)}">${esc(t.id)}</abbr>`)
        .join(", ");
      return `<li class="det" id="${esc(d.id.toLowerCase())}" data-family="${esc(d.families.join(" "))}">
  <div class="det-head"><span class="det-id">${esc(d.id)}</span><span class="sev sev-${esc(d.severity)}">${esc(d.severity)}</span></div>
  <h3><a href="${esc(d.url)}">${esc(d.name)}</a></h3>
  <p>${esc(d.description)}</p>
  <dl>
    <div><dt>Family</dt><dd>${esc(d.families.join(", "))}</dd></div>
    <div><dt>Module</dt><dd>${esc(d.modules.map(title).join(", "))}</dd></div>
    <div><dt>ATT&amp;CK</dt><dd>${attack}</dd></div>
    <div><dt>Content</dt><dd>${esc(queries.join(", "))}</dd></div>
    <div><dt>Kingpin</dt><dd><code>${esc(d.kingpin)}</code></dd></div>
    <div><dt>To verify in lab</dt><dd>${esc(d.verify_in_lab)}</dd></div>
  </dl>
</li>`;
    })
    .join("\n");
}

function familyHtml(catalog: Detection[], family: string): string {
  const ids = catalog.filter((d) => d.families.includes(family));
  return ids.map((d) => `<a href="#${esc(d.id.toLowerCase())}">${esc(d.id)}</a>`).join(" ");
}

function statusHtml(s: Status): string {
  const card = (n: string, label: string, note: string, tone = ""): string =>
    `<li class="stat ${tone}"><span class="stat-n">${n}</span><span class="stat-label">${label}</span><span class="stat-note">${note}</span></li>`;
  return [
    card(
      `${s.detections}`,
      "detections, proven offline",
      `Each has Sentinel KQL, a Python reference, and true-positive and false-positive scenario tests on fixture telemetry. ${s.sigma} ship Sigma, ${s.defender} ship Defender XDR KQL.`,
      "ok",
    ),
    card(
      `${s.simulated.detected}/${s.simulated.total}`,
      "simulated scorecard",
      `<strong>${esc(s.simulated_label)}.</strong> Every Kingpin technique replayed against fixtures fires its expected detection.`,
      "sim",
    ),
    card(
      `${s.lab.run}/${s.lab.total}`,
      "lab scorecard runs",
      `LAB-PENDING. ${s.techniques} Kingpin techniques (${s.replays} replay) are written and unit-tested; none has run in the lab yet, so there is no lab evidence to show.`,
      "pending",
    ),
    card(
      `${s.verify_in_lab}`,
      "VERIFY-IN-LAB markers",
      "Every table, column or event ID written from documentation and not yet confirmed in a live workspace is marked in the KQL.",
      "pending",
    ),
  ].join("\n");
}

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

function siteData(): Plugin {
  const apiDir = join(DATA, "api");
  return {
    name: "daredevil-site-data",
    transformIndexHtml: {
      order: "pre",
      handler(html) {
        const catalog = readData<Detection[]>("catalog.json");
        const status = readData<Status>("status.json");
        let out = html
          .replaceAll("%SITE_URL%", SITE_URL)
          .replaceAll("%VERSION%", esc(status.version))
          .replaceAll("%DETECTIONS%", esc(status.detections))
          .replace("<!-- @catalog -->", catalogHtml(catalog))
          .replace("<!-- @status -->", statusHtml(status));
        for (const family of ["kill", "silence", "deceive", "erase"]) {
          out = out.replace(`<!-- @family:${family} -->`, familyHtml(catalog, family));
        }
        return out;
      },
    },
    // Dev server: serve the exported API at <base>demo/api/.
    configureServer(server) {
      server.middlewares.use(`${BASE}demo/api/`, (req, res, next) => {
        const file = resolve(apiDir, decodeURIComponent((req.url ?? "").split("?")[0] ?? "").replace(/^\//, ""));
        if (!file.startsWith(apiDir + sep) || !existsSync(file)) return next();
        res.setHeader("Content-Type", "application/json");
        res.end(readFileSync(file));
      });
    },
    generateBundle() {
      if (!existsSync(apiDir)) {
        this.error(`${apiDir} is missing: run \`uv run daredevil export site\` first.`);
      }
      for (const file of walk(apiDir)) {
        this.emitFile({
          type: "asset",
          fileName: `demo/api/${relative(apiDir, file).split(sep).join("/")}`,
          source: readFileSync(file),
        });
      }
      this.emitFile({
        type: "asset",
        fileName: "robots.txt",
        source: `User-agent: *\nAllow: /\nSitemap: ${SITE_URL}sitemap.xml\n`,
      });
      this.emitFile({
        type: "asset",
        fileName: "sitemap.xml",
        source: `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${SITE_URL}</loc></url>
  <url><loc>${SITE_URL}demo/</loc></url>
</urlset>
`,
      });
    },
  };
}

export default defineConfig({
  root: resolve(import.meta.dirname, "site"),
  base: BASE,
  publicDir: resolve(import.meta.dirname, "public"),
  plugins: [react(), siteData()],
  server: { fs: { allow: [import.meta.dirname] } },
  build: {
    outDir: resolve(import.meta.dirname, "dist-site"),
    emptyOutDir: true,
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, "site/index.html"),
        demo: resolve(import.meta.dirname, "site/demo/index.html"),
      },
    },
  },
});
