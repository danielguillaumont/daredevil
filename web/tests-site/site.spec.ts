import { expect, test, type Page } from "@playwright/test";
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const IMG = fileURLToPath(new URL("../../docs/img/", import.meta.url));
// The catalog is generated from detections/, so count the folders rather than hard-code a number.
const DETECTIONS = readdirSync(fileURLToPath(new URL("../../detections/", import.meta.url))).filter((d) =>
  /^DD-\d{3}-/.test(d),
).length;
const DEMO = "Demo — synthetic fixture data";
const SIMULATED = "SIMULATED — fixture replay, not lab evidence";

function collectErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("response", (r) => {
    if (r.status() >= 400) errors.push(`${r.status()} ${r.url()}`);
  });
  return errors;
}

async function noHorizontalScroll(page: Page) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
}

test("landing page: story, monitor, generated catalog, honest status, metadata", async ({ page }) => {
  const errors = collectErrors(page);
  await page.goto("./");
  await expect(page).toHaveTitle(/Daredevil/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "Attackers blind your EDR first. Daredevil hears the silence.",
  );

  // The monitor: blinded by default, asleep on the toggle; no JavaScript involved.
  const blinded = page.locator('.mon-body[data-mode="blinded"]');
  const asleep = page.locator('.mon-body[data-mode="asleep"]');
  await expect(blinded).toBeVisible();
  await expect(asleep).toBeHidden();
  await expect(blinded.locator(".mon-row.silent")).toHaveCount(1);
  await expect(blinded).toContainText("DD-001");
  await page.locator('label[for="mon-asleep"]').click();
  await expect(asleep).toBeVisible();
  await expect(blinded).toBeHidden();
  await expect(asleep.locator(".mon-row.silent")).toHaveCount(6);
  await expect(asleep).toContainText("No alert");

  for (const family of ["Kill", "Silence", "Deceive", "Erase"]) {
    await expect(page.locator("#families h3", { hasText: family })).toHaveCount(1);
  }
  await expect(page.locator(".catalog .det")).toHaveCount(DETECTIONS);
  await expect(page.locator("#dd-001 h3")).toContainText("Blinded host");
  await page.locator('label[for="f-erase"]').click();
  await expect(page.locator("#dd-001")).toBeHidden();
  await expect(page.locator("#dd-009")).toBeVisible();
  await page.locator('label[for="f-all"]').click();

  await page.locator('label[for="tab-docker"]').click();
  await expect(page.locator('[data-tab="docker"]')).toContainText("ghcr.io/danielguillaumont/daredevil");

  await expect(page.locator("#status")).toContainText("LAB-PENDING");
  await expect(page.locator("#status")).toContainText(SIMULATED);
  await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
    "content",
    /\/daredevil\/social-preview\.png$/,
  );
  await expect(page.locator("html")).not.toContainText("%"); // every placeholder was filled
  if (process.env.SITE_SHOTS) {
    await page.goto("./");
    await page.screenshot({ path: `${IMG}site-landing.png`, animations: "disabled" });
    // The README's hero pair: the same quiet EDR on a sleeping and on a blinded host. The
    // toggle and caption only make sense on the page, so they are left out of the stills.
    const monitor = page.locator("figure.monitor");
    const style = `html, body, .hero { background: none !important }
      body::before, body::after, .hero::before, .hero::after { display: none !important }
      .mon-toggle, .monitor figcaption { visibility: hidden; position: absolute }
      figure.monitor { width: 620px; max-width: none; box-shadow: none }`;
    for (const mode of ["blinded", "asleep"]) {
      await page.locator(`label[for="mon-${mode}"]`).click();
      await monitor.screenshot({
        path: `${IMG}monitor-${mode}.png`,
        animations: "disabled",
        omitBackground: true,
        style,
      });
    }
  }
  expect(errors).toEqual([]);
});

test("landing page fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await page.goto("./");
  await noHorizontalScroll(page);
});

test("live demo: banner, blinded host, case file", async ({ page }) => {
  const errors = collectErrors(page);
  await page.goto("./");
  await page.getByRole("link", { name: "Try the live demo" }).first().click();
  await expect(page.getByTestId("demo-banner")).toContainText(DEMO);

  await page.goto("demo/?play=0&t=15:00&host=WIN11-LAB-02");
  await expect(page.getByTestId("clock")).toHaveText("15:00 UTC");
  await expect(page.getByTestId("demo-banner")).toBeVisible();
  await expect(page.locator('[data-host="WIN11-LAB-02"]')).toHaveAttribute("data-status", "blinded");
  await expect(page.locator('[data-host="WIN11-LAB-01"]')).toHaveAttribute("data-status", "asleep");
  await expect(page.getByTestId("simulated")).toHaveText(SIMULATED);

  await page.getByTestId("open-case").first().click();
  const view = page.getByTestId("case-view");
  await expect(view).toContainText("is blinded");
  await expect(view).toContainText("Recommendations only");
  await expect(view).toContainText("DD-003");
  await expect(page.getByTestId("demo-banner")).toBeVisible(); // persists over the case view
  if (process.env.SITE_SHOTS) {
    await page.keyboard.press("Escape");
    await page.screenshot({ path: `${IMG}site-demo.png`, animations: "disabled" });
  }
  expect(errors).toEqual([]);
});

test("demo fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("demo/?play=0&t=15:00");
  await expect(page.getByTestId("demo-banner")).toBeVisible();
  await noHorizontalScroll(page);
});
