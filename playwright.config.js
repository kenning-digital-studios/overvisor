// SPDX-License-Identifier: AGPL-3.0-or-later
// UI tests run against the production build served by `vite preview`.
// The app reads bundled fixtures only; e2e/helpers.js fails any test whose page requests another host.
// LIVE-01: e2e/live.spec.js runs a VITE_ADAPTER=pve build (dist-pve/) against e2e/mock-api.mjs, which serves the
// captures through the API's routes on PW_PORT + 1. Nothing leaves 127.0.0.1.
import { defineConfig } from '@playwright/test'

// PW_PORT lets two checkouts on one machine run their suites at the same time.
const PORT = Number(process.env.PW_PORT) || 4173
const LIVE_PORT = PORT + 1

// SCREENSHOTS=1: the pictures show the example cluster's own day, not the day they were made. The mock API and the pages
// (e2e/helpers.js) add this offset to their clocks: a run starts at 2026-10-05 10:05 UTC. The footer's version is fixed too.
if (process.env.SCREENSHOTS) {
  process.env.CLOCK_OFFSET_MS ??= String(Date.parse('2026-10-05T10:05:00Z') - Date.now())
  process.env.APP_VERSION ??= '2026.10.05-1'
}

export default defineConfig({
  testDir: './e2e',
  reporter: [['list']],
  forbidOnly: !!process.env.CI,
  use: { baseURL: `http://127.0.0.1:${PORT}`, serviceWorkers: 'block', timezoneId: 'UTC' },
  webServer: [
    {
      command: `npx vite preview --host 127.0.0.1 --port ${PORT} --strictPort`,
      url: `http://127.0.0.1:${PORT}`,
      reuseExistingServer: false,
    },
    {
      command: `VITE_ADAPTER=pve npx vite build --outDir dist-pve --emptyOutDir --logLevel warn && node scripts/check-bundle.mjs dist-pve && node e2e/mock-api.mjs dist-pve ${LIVE_PORT}`,
      url: `http://127.0.0.1:${LIVE_PORT}/healthz.json`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
})
