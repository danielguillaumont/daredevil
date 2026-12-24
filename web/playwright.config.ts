import { defineConfig, devices } from "@playwright/test";

// Drives the built UI (npm run build) served by `daredevil serve` on the offline demo fixture.
// `npm run screenshots` checks the demo story and refreshes docs/img/radar-*.png.
const PORT = 8765;

export default defineConfig({
  testDir: "tests",
  timeout: 60_000,
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    ...devices["Desktop Chrome"],
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2, // sharp screenshots in the docs
    colorScheme: "dark",
  },
  webServer: {
    command: `uv run daredevil serve --offline ../tests/fixtures/demo --port ${PORT}`,
    url: `http://127.0.0.1:${PORT}/api/health`,
    timeout: 120_000,
    reuseExistingServer: false,
  },
});
