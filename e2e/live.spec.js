// SPDX-License-Identifier: AGPL-3.0-or-later
// LIVE-01: the VITE_ADAPTER=pve build against a mock overvisor-api (e2e/mock-api.mjs, serving the example data).
// Each test has a mock session of its own (its mode and its list of calls): other files' pages use the shared one at the same time.
import { expect, test as base } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
// `request` is the page's: the session is a cookie of its browser context.
const test = base.extend({ request: ({ page }, use) => use(page.request) })
test.use({ baseURL: LIVE })

const setMode = (request, m) => request.get(`${LIVE}/__mock/mode?m=${m}`)

test.beforeEach(({ request }) => request.get(`${LIVE}/__mock/session?role=admin`))

test('guests page on live data: table, tiles, "Live · updated" label, no capture wording', async ({ page, request }) => {
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveText(/^Live · \d+s ago$/)
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  await expect(page.getByTestId('tile-running')).toContainText('26')
  await expect(page.getByTestId('tile-templates')).toContainText('3')
  await expect(page.locator('tr[data-vmid]')).toHaveCount(27)
  await expect(page.locator('tr[data-vmid="218"]')).toContainText('10 d') // uptime from the live status
  await expect(page.getByTestId('cpu-bar').first()).toBeVisible()
  await expect(page.getByTestId('full-detail')).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText('capture')
  await expect(page.locator('body')).not.toContainText('prototype data')
  await expect(page.getByTestId('data-sources')).toContainText('live from cluster acme-lab through overvisor-api (Proxmox VE 9.3.1)')
  // Every request the page made went to /api/v1 with GET, on its fixed routes (ACT-01 adds /me and the task list,
  // OPS-01 the alerts, UI-02 the guest-agent addresses, and whether changes need the person's own sign-in to Proxmox; looking changes nothing).
  const calls = await (await request.get(`${LIVE}/__mock/calls`)).json()
  expect(calls.length).toBeGreaterThan(5)
  for (const c of calls) {
    expect(c.method).toBe('GET')
    // CLU-01: the cluster's routes are under /api/v1/clusters/acme-lab/; /api/v1/clusters is the registry (the switcher),
    // /api/v1/site the deployment's policy (GEN-01).
    expect(c.path).toMatch(/^\/api\/v1\/(site|clusters|clusters\/acme-lab\/(cluster\/(resources|status|ha\/status|ha\/rules)|nodes|storage\/config|live|meta|nodes\/node\d\/storage|vms\/node\d\/\d+(\/rrd\?timeframe=(hour|day|week))?|me|tasks\?since=\d+|jobs\?since=\d+|alerts|ips|pve-signin))$/)
  }
})

test('a VM page on live data: header, charts, snapshots, day and week charts', async ({ page }) => {
  await page.goto('/guests/218')
  await expect(page.getByTestId('vm-header')).toContainText('VMID 218')
  await expect(page.getByTestId('vm-node')).toContainText('node2')
  await expect(page.getByTestId('chart-cpu')).toBeVisible()
  await expect(page.getByText(/^One-minute averages, /)).toBeVisible()
  await expect(page.getByTestId('fact-snapshots')).toContainText('0')
  await expect(page.getByTestId('disk-list')).toBeVisible()
  await expect(page.getByTestId('live-status')).toHaveText(/^Live · \d+s ago$/)
  await expect(page.getByTestId('as-of')).toContainText('Live metrics (uptime, health, charts) as of')
  // A guest with no example config still opens (the mock answers with a minimal one), and nothing says "prototype".
  // (UI-02 gave erp1, 210, a synthetic config for its Overview; 236 still has none.)
  await page.goto('/guests/236')
  await expect(page.getByTestId('vm-header')).toContainText('VMID 236')
  await expect(page.locator('body')).not.toContainText('prototype data')
  // The mock has no day series: the charts say that there is no data yet, not an error.
  await page.getByRole('radio', { name: /24 h|Day/i }).click()
  await expect(page.getByText('No data yet').first()).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('refreshes every 10 s', async ({ page, request }) => {
  await page.clock.install()
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  const count = async () => (await (await request.get(`${LIVE}/__mock/calls`)).json()).filter((c) => c.path === '/api/v1/clusters/acme-lab/cluster/resources').length
  const first = await count()
  await page.clock.runFor(10_500)
  await expect.poll(count).toBeGreaterThan(first)
})

test('fetches /live every 30 s, not on every 10 s poll', async ({ page }) => {
  // this page's own answers, not the mock's list: the page plans its next read when an answer is there, so the clock must not run on before the first one
  const got = { live: 0, res: 0 }
  page.on('response', (r) => { const { pathname: p } = new URL(r.url()); if (p === '/api/v1/clusters/acme-lab/live') got.live += 1; if (p === '/api/v1/clusters/acme-lab/cluster/resources') got.res += 1 })
  await page.clock.install()
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  await expect.poll(() => got.live).toBe(1)
  const now = () => page.evaluate(() => Date.now())
  const t0 = await now()
  const res0 = got.res
  // a timer starts when the page has taken the answers in, which on a busy host is a moment after they are here: so the clock goes on second by second
  const until = (seen) => expect.poll(async () => { await page.clock.runFor(1_000); return seen() }, { intervals: [50], timeout: 15_000 }).toBe(true)
  await page.clock.runFor(8_500)
  await until(() => got.res > res0)
  expect(got.live).toBe(1)
  await until(() => got.live > 1)
  const took = await now() - t0
  expect(got.live).toBe(2)
  expect(took).toBeGreaterThan(29_000)
  // and not much later either, told in polls: with a slow answer the clock is ahead of the page
  expect(got.res - res0).toBeGreaterThanOrEqual(2)
  expect(got.res - res0).toBeLessThanOrEqual(4)
})

test('stale: amber "Stale" label, data still shown', async ({ page, request }) => {
  await setMode(request, 'stale')
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveText(/^Stale · \d+s ago$/)
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'stale')
  await expect(page.locator('tr[data-vmid]')).toHaveCount(27)
})

test('unreachable: red "Cluster unreachable"', async ({ page, request }) => {
  await setMode(request, 'unreachable')
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveText('Cluster unreachable')
  await expect(page.getByRole('alert')).toContainText('Cluster unreachable')
})

test('Proxmox refuses the token: "Not authorised"', async ({ page, request }) => {
  await setMode(request, 'unauthorized')
  await page.goto('/guests')
  await expect(page.getByTestId('live-status')).toHaveText('Not authorised')
  await expect(page.getByRole('alert')).toContainText('Not authorised')
  // UI-03 review F1: why and what to do, shown without hover, and the pill's description
  await expect(page.getByTestId('live-reason')).toBeVisible()
  await expect(page.getByTestId('live-reason')).toContainText('check overvisor-api')
  await expect(page.getByTestId('live-status')).toHaveAccessibleDescription(/token may be wrong or revoked/)
})

test('the cluster going away keeps the last data on screen and says so', async ({ page, request }) => {
  await page.clock.install()
  await page.goto('/guests')
  await expect(page.locator('tr[data-vmid]')).toHaveCount(27)
  await setMode(request, 'unreachable')
  await page.clock.runFor(10_500)
  await expect(page.getByTestId('live-status')).toHaveText('Cluster unreachable')
  await expect(page.locator('tr[data-vmid]')).toHaveCount(27)
})

// Not a test: SCREENSHOTS=1 npx playwright test e2e/live.spec.js writes docs/screenshots/live-*.png (the pve build on
// the mock API, which serves the example data: the figures are the example data's, the chrome is the live one).
test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ viewport: { width: 1920, height: 1080 }, reducedMotion: 'reduce' })
  test('live header, guests and VM 218 (dark)', async ({ page }) => {
    await page.addInitScript(() => { try { localStorage.setItem('pm:theme', 'dark') } catch { /* ignore */ } })
    await page.goto('/guests')
    await expect(page.getByTestId('live-status')).toHaveText(/^Live · \d+s ago$/)
    await expect(page.locator('tr[data-vmid]')).toHaveCount(27)
    await page.mouse.move(0, 0)
    await page.screenshot({ path: 'docs/screenshots/live-guests-dark.png' })
    await page.goto('/guests/218')
    await expect(page.getByTestId('chart-cpu')).toBeVisible()
    await page.screenshot({ path: 'docs/screenshots/live-vm-218-dark.png' })
  })
})
