import { expect, test, type Page } from "@playwright/test";
import { fileURLToPath } from "node:url";

const IMG = fileURLToPath(new URL("../../docs/img/", import.meta.url));
const SIMULATED = "SIMULATED — fixture replay, not lab evidence";

async function at(page: Page, time: string, host = "WIN11-LAB-02") {
  await page.goto(`/?play=0&t=${time}&host=${host}`);
  // The first request builds the replay on the server, which can take a few seconds cold.
  await expect(page.getByTestId("clock")).toHaveText(`${time} UTC`, { timeout: 20_000 });
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: `${IMG}${name}.png`, animations: "disabled" });
}

test("before the attack every host is normal", async ({ page }) => {
  await at(page, "12:00");
  await expect(page.getByTestId("simulated")).toHaveText(SIMULATED);
  await expect(page.locator("[data-status=blinded]")).toHaveCount(0);
  await expect(page.getByTestId("status-line")).toContainText("no host blinded");
  await expect(page.getByTestId("open-case")).toHaveCount(0); // the case doesn't exist yet
  await shot(page, "radar-normal");
});

test("the blinded host pulses red while the sleeping laptop stays quiet", async ({ page }) => {
  await at(page, "15:00");
  await expect(page.locator('[data-host="WIN11-LAB-02"]')).toHaveAttribute("data-status", "blinded");
  await expect(page.locator('[data-host="WIN11-LAB-01"]')).toHaveAttribute("data-status", "asleep");
  await expect(page.locator('[data-host="WIN11-LAB-02"] .seg.light-red')).toHaveCount(1);
  await expect(page.getByTestId("status-line")).toContainText("WIN11-LAB-02 blinded");
  await expect(page.getByTestId("feed")).toContainText("DD-001");
  await shot(page, "radar-blinded");
});

test("the case opens with the Verdict case file", async ({ page }) => {
  await at(page, "15:00");
  await page.getByTestId("open-case").first().click();
  const view = page.getByTestId("case-view");
  await expect(view).toContainText("is blinded");
  await expect(view).toContainText(SIMULATED);
  await expect(view).toContainText("Recommendations only");
  await expect(view).toContainText("network layer");
  await expect(view).toContainText("DD-003");
  await shot(page, "radar-case");
  await page.keyboard.press("Escape");
  await expect(view).toHaveCount(0);
});

test("phone width has no horizontal scroll", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await at(page, "15:00");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

// Opt-in (RADAR_GIF=1): frames for docs/img/radar-demo.gif, assembled by scripts/radar_gif.py.
test("gif frames", async ({ page }) => {
  test.skip(!process.env.RADAR_GIF, "set RADAR_GIF=1 to capture GIF frames");
  test.setTimeout(180_000);
  const out = fileURLToPath(new URL("../test-results/gif/", import.meta.url));
  let n = 0;
  const grab = async (repeat = 1, gap = 160) => {
    for (let i = 0; i < repeat; i++) {
      await page.screenshot({ path: `${out}${String(n++).padStart(3, "0")}.png` });
      await page.waitForTimeout(gap);
    }
  };
  await at(page, "12:45");
  const slider = page.getByRole("slider");
  await grab(4);
  for (let i = 0; i < 10; i++) {
    await slider.press("ArrowRight");
    await grab(2);
  }
  await grab(10);
  await page.getByTestId("open-case").first().click();
  await expect(page.getByTestId("case-view")).toContainText("is blinded");
  await grab(12, 250);
});
