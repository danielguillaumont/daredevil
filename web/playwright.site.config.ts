import { defineConfig, devices } from "@playwright/test";

// Smoke test of the project site (npm run build:site). By default it serves dist-site/ with
// `vite preview`; set SITE_BASE_URL to test a deployed copy instead (for example the live
// GitHub Pages URL), and SITE_SHOTS=1 to refresh docs/img/site-*.png.
const PORT = 4173;
const remote = process.env.SITE_BASE_URL;

export default defineConfig({
  testDir: "tests-site",
  timeout: 60_000,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: remote ?? `http://127.0.0.1:${PORT}/daredevil/`,
    ...devices["Desktop Chrome"],
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2, // sharp screenshots in the docs
    colorScheme: "dark",
  },
  ...(remote
    ? {}
    : {
        webServer: {
          command: "npm run preview:site",
          url: `http://127.0.0.1:${PORT}/daredevil/`,
          timeout: 60_000,
          reuseExistingServer: false,
        },
      }),
});
