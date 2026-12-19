import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  use: {
    baseURL: "http://localhost:4400",
    colorScheme: "light",
    viewport: { width: 900, height: 430 },
    deviceScaleFactor: 2,
  },
  // Fake Google, crabbyauth, fake Grafana and a fake Traefik dashboard (examples/demo.rs).
  webServer: {
    command: "cargo run --example demo",
    cwd: "..",
    url: "http://localhost:4400/healthz",
    timeout: 300_000,
    reuseExistingServer: !process.env.CI,
  },
});
