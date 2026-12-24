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

const FAMILY_WORD: Record<string, string> = {
  kill: "Kill",
  silence: "Silence",
  deceive: "Deceive",
  erase: "Erase",
};

function catalogHtml(catalog: Detection[]): string {
  return catalog
    .map((d) => {
      const queries = [
        d.queries.sentinel && "Sentinel KQL",
        d.queries.defender && "Defender XDR KQL",
        d.queries.sigma && "Sigma",
      ].filter(Boolean);
      const attack = d.attack
        .map((t) => `<abbr title="${esc(t.name)}">${esc(t.id)}</abbr>`)
        .join(", ");
      const families = d.families.map((f) => FAMILY_WORD[f] ?? title(f)).join(" · ");
      return `<li class="det" id="${esc(d.id.toLowerCase())}" data-family="${esc(d.families.join(" "))}">
  <details>
    <summary>
      <span class="det-id">${esc(d.id)}</span>
      <h3>${esc(d.name)}</h3>
      <span class="det-fam">${esc(families)}</span>
      <span class="sev sev-${esc(d.severity)}">${esc(d.severity)}</span>
    </summary>
    <div class="det-body">
      <p>${esc(d.description)}</p>
      <dl>
        <div><dt>Module</dt><dd>${esc(d.modules.map(title).join(", "))}</dd></div>
        <div><dt>ATT&amp;CK</dt><dd>${attack}</dd></div>
        <div><dt>Ships as</dt><dd>${esc(queries.join(", "))}</dd></div>
        <div><dt>Proven by</dt><dd><code>${esc(d.kingpin)}</code></dd></div>
        <div><dt>To verify in lab</dt><dd>${esc(d.verify_in_lab)}</dd></div>
      </dl>
      <a class="det-link" href="${esc(d.url)}">Queries, tests and triage steps <span aria-hidden="true">→</span></a>
    </div>
  </details>
</li>`;
    })
    .join("\n");
}

function familyHtml(catalog: Detection[], family: string): string {
  const ids = catalog.filter((d) => d.families.includes(family));
  return ids
    .map((d) => `<a class="chip" href="#${esc(d.id.toLowerCase())}" title="${esc(d.name)}">${esc(d.id)}</a>`)
    .join(" ");
}

function familyCount(catalog: Detection[], family: string): number {
  return catalog.filter((d) => d.families.includes(family)).length;
}

function statsHtml(s: Status): string {
  const stat = (n: string | number, label: string): string =>
    `<li><span class="n">${esc(n)}</span><span class="l">${label}</span></li>`;
  return [
    stat(s.detections, "detections"),
    stat(4, "ways to blind an EDR, all covered"),
    stat(s.defender, "Defender XDR hunting queries"),
    stat(s.sigma, "Sigma rules"),
    stat(0, "agents to install"),
  ].join("\n");
}

function statusHtml(s: Status): string {
  const card = (n: string, label: string, note: string, tone = ""): string =>
    `<li class="stat ${tone}"><span class="stat-n">${n}</span><span class="stat-label">${label}</span><span class="stat-note">${note}</span></li>`;
  return [
    card(
      `${s.detections}`,
      "detections, tested offline",
      `Each has Sentinel KQL, a Python twin, and true-positive and false-positive scenario tests on fixture telemetry. ${s.sigma} ship Sigma, ${s.defender} ship Defender XDR KQL.`,
      "ok",
    ),
    card(
      `${s.simulated.detected}/${s.simulated.total}`,
      "fire in the simulated scorecard",
      `<strong>${esc(s.simulated_label)}.</strong> Every Kingpin technique replayed against fixtures fires its expected detection.`,
      "sim",
    ),
    card(
      `${s.lab.run}/${s.lab.total}`,
      "run in a real lab so far",
      s.lab.run
        ? `${s.lab.detected} of those ${s.lab.run} raised their expected Sentinel alert, with an evidence file for each run. The other ${s.lab.total - s.lab.run} are LAB-PENDING: written and tested offline, not yet run on a lab host.`
        : `LAB-PENDING. ${s.techniques} Kingpin techniques (${s.replays} of them replays) are written and unit-tested, and the lab builds with one script. None has run there yet, so there is no lab evidence to show.`,
      "pending",
    ),
    card(
      `${s.verify_in_lab}`,
      "VERIFY-IN-LAB markers",
      "Every table, column or event ID taken from documentation and not yet confirmed in a live workspace is marked in the KQL.",
      "pending",
    ),
  ].join("\n");
}

// ---- The sense monitor: telemetry volume per sense, drawn at build time ----

type Sense = { key: string; label: string; every: number; base: number; amp: number; burst: number };

// Event-rate shapes only; the bars are illustrative, not data.
const SENSES: Sense[] = [
  { key: "edr", label: "EDR", every: 1, base: 0.45, amp: 0.45, burst: 0.1 },
  { key: "eventlog", label: "Event logs", every: 1, base: 0.3, amp: 0.35, burst: 0.08 },
  { key: "sysmon", label: "Sysmon", every: 1, base: 0.35, amp: 0.4, burst: 0.06 },
  { key: "network", label: "Network", every: 1, base: 0.2, amp: 0.5, burst: 0.15 },
  { key: "dns", label: "DNS", every: 2, base: 0.25, amp: 0.4, burst: 0.1 },
  { key: "identity", label: "Identity", every: 3, base: 0.15, amp: 0.45, burst: 0.2 },
];

type Mode = "blinded" | "asleep";

const W = 480; // trace width in viewBox units
const H = 36;
const STEP = 6;
const CUT = 0.62; // where the story happens, as a fraction of the trace

function prng(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function bars(sense: Sense, seed: number, from: number, to: number): string {
  const rnd = prng(seed);
  let d = "";
  for (let x = 0, i = 0; x < W; x += STEP, i++) {
    const r = rnd();
    const r2 = rnd();
    if (x < from || x >= to || i % sense.every !== 0) continue;
    let h = sense.base + sense.amp * r;
    if (r2 < sense.burst) h = Math.min(1, h + 0.35);
    const px = Math.max(2, Math.round(h * (H - 6)));
    d += `M${x + 1} ${H - px}h3v${px}h-3z`;
  }
  return d;
}

function monitorHtml(mode: Mode): string {
  const cut = Math.round(W * CUT);
  const rows = SENSES.map((sense, i) => {
    const silent = mode === "asleep" || sense.key === "edr";
    const d = silent ? bars(sense, 7 + i, 0, cut) : bars(sense, 7 + i, 0, W);
    const flat = silent
      ? `<line class="flat" x1="${cut}" y1="${H - 1}" x2="${W}" y2="${H - 1}" vector-effect="non-scaling-stroke" />`
      : "";
    const state = silent
      ? `<span class="mon-state ${mode === "blinded" ? "is-dead" : "is-quiet"}">silent</span>`
      : `<span class="mon-state is-live">talking</span>`;
    return `<li class="mon-row${silent ? " silent" : ""}" data-sense="${sense.key}">
  <span class="mon-label">${sense.label}</span>
  <svg class="trace" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">
    <path d="${d}" />${flat}
  </svg>
  ${state}
</li>`;
  }).join("\n");
  const event =
    mode === "blinded" ? "14:02 · firewall rule cuts the EDR off" : "14:00 · lid closed";
  const verdict =
    mode === "blinded"
      ? `<p class="mon-verdict is-dead"><span class="dot" aria-hidden="true"></span><strong>Blinded.</strong> The EDR is silent, five other senses are still talking. <span class="mon-alert">Alert: DD-001</span></p>`
      : `<p class="mon-verdict is-quiet"><span class="dot" aria-hidden="true"></span><strong>Asleep.</strong> Every sense went quiet at once. <span class="mon-alert">No alert</span></p>`;
  return `<div class="mon-body" data-mode="${mode}">
  <div class="mon-axis" style="--cut: ${CUT}"><span class="mon-event">${event}</span></div>
  <ol class="mon-rows" style="--cut: ${CUT}">
${rows}
  </ol>
  ${verdict}
</div>`;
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
          .replace("<!-- @stats -->", statsHtml(status))
          .replace("<!-- @status -->", statusHtml(status))
          .replace("<!-- @monitor:blinded -->", monitorHtml("blinded"))
          .replace("<!-- @monitor:asleep -->", monitorHtml("asleep"));
        for (const family of ["kill", "silence", "deceive", "erase"]) {
          out = out
            .replace(`<!-- @family:${family} -->`, familyHtml(catalog, family))
            .replaceAll(`%COUNT:${family}%`, esc(familyCount(catalog, family)));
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
