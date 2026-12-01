// Lighthouse over the built project site (served by `npm run preview:site`), with Playwright's
// Chromium. Each page and preset runs RUNS times; the median per category is reported (stdout,
// and the GitHub job summary in CI). Exits 1 if a gated page scores below MIN in any category,
// unless LH_REPORT_ONLY=1 (used for the deployed site, after the fact).
//
//   node scripts/lighthouse.mjs [base-url]     default http://127.0.0.1:4173/daredevil/
import { spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "@playwright/test";

const LIGHTHOUSE = "lighthouse@12.8.2";
const BASE = process.argv[2] ?? "http://127.0.0.1:4173/daredevil/";
const RUNS = Number(process.env.LH_RUNS ?? 3);
const MIN = 90;
const CATEGORIES = ["performance", "accessibility", "best-practices", "seo"];
const PAGES = [
  { name: "Landing", path: "", gate: true },
  { name: "Live demo", path: "demo/", gate: false }, // reported, not gated: see ADR 0013
];
const PRESETS = ["mobile", "desktop"];

const scratch = mkdtempSync(join(tmpdir(), "dd-lh-"));
// On Windows the command goes through cmd.exe, which needs arguments with spaces quoted.
const quote = (a) => (process.platform === "win32" && a.includes(" ") ? `"${a}"` : a);
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const rows = [];
let failed = false;

try {
  for (const page of PAGES) {
    for (const preset of PRESETS) {
      const scores = Object.fromEntries(CATEGORIES.map((c) => [c, []]));
      for (let i = 0; i < RUNS; i++) {
        const out = join(scratch, "report.json");
        const args = [
          "-y",
          LIGHTHOUSE,
          BASE + page.path,
          `--only-categories=${CATEGORIES.join(",")}`,
          "--output=json",
          `--output-path=${out}`,
          "--chrome-flags=--headless=new --no-sandbox",
          "--quiet",
          ...(preset === "desktop" ? ["--preset=desktop"] : []),
        ];
        const run = spawnSync("npx", args.map(quote), {
          stdio: "inherit",
          shell: process.platform === "win32",
          env: { ...process.env, CHROME_PATH: chromium.executablePath() },
        });
        if (run.status !== 0) throw new Error(`lighthouse exited ${run.status}`);
        const report = JSON.parse(readFileSync(out, "utf-8"));
        for (const c of CATEGORIES) scores[c].push(Math.round(report.categories[c].score * 100));
      }
      const result = Object.fromEntries(CATEGORIES.map((c) => [c, median(scores[c])]));
      const low = page.gate && CATEGORIES.some((c) => result[c] < MIN);
      failed ||= low;
      rows.push(`| ${page.name} | ${preset} | ${CATEGORIES.map((c) => result[c]).join(" | ")} |${low ? " below " + MIN : ""}`);
    }
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

const table = [
  `Lighthouse ${LIGHTHOUSE.split("@")[1]}, median of ${RUNS} run(s), ${BASE}`,
  "",
  "| Page | Preset | Performance | Accessibility | Best practices | SEO |",
  "|---|---|---|---|---|---|",
  ...rows,
  "",
].join("\n");
console.log(table);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Site Lighthouse\n\n${table}\n`);
process.exit(failed && process.env.LH_REPORT_ONLY !== "1" ? 1 : 0);
