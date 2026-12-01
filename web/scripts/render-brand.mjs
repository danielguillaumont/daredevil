// Rasterise brand assets with Playwright's Chromium. Called by scripts/build_brand.py with a
// JSON file of jobs: {svg, size, out} renders an SVG square with a transparent background;
// {html, width, height, out} renders a page (the social preview).
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { chromium } from "@playwright/test";

const jobs = JSON.parse(readFileSync(process.argv[2], "utf-8"));
const scratch = mkdtempSync(join(tmpdir(), "dd-brand-"));
const browser = await chromium.launch();
try {
  for (const job of jobs) {
    if (job.svg) {
      const page = await browser.newPage({ viewport: { width: job.size, height: job.size } });
      // A file:// page may load a file:// image; about:blank may not.
      const html = join(scratch, "icon.html");
      const src = pathToFileURL(job.svg).href;
      writeFileSync(
        html,
        `<html><body style="margin:0;background:transparent"><img src="${src}" width="${job.size}" height="${job.size}" style="display:block"></body></html>`,
      );
      await page.goto(pathToFileURL(html).href);
      await page.screenshot({ path: job.out, omitBackground: true });
      await page.close();
    } else {
      const page = await browser.newPage({ viewport: { width: job.width, height: job.height } });
      await page.goto(pathToFileURL(job.html).href);
      await page.evaluate(() => document.fonts.ready);
      await page.screenshot({ path: job.out });
      await page.close();
    }
    console.log(`rendered ${job.out}`);
  }
} finally {
  await browser.close();
  rmSync(scratch, { recursive: true, force: true });
}
