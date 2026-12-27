// SPDX-License-Identifier: AGPL-3.0-or-later
// TIER-01: failover tiers. The pve build against the mock API (e2e/mock-api.mjs + mock-clu01.mjs): tier badges on the
// guest list and the VM header, the Failover tier field in Edit Settings → Options (one tier-N tag), the cluster view's
// N+1 per tier with the monitoring's note and the CRS auto-rebalance settings, and "Held after failure" (invented:
// fixtures/clu-01-synthetic/held-acme-lab.json) whose Start checks the fit first and then uses the normal start.
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, { role = 'admin' } = {}) {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
}
const calls = async (page) => (await page.request.get('/__mock/calls')).json()
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

test('guest list: an HA guest shows its tier (untagged = tier 1); a guest HA does not manage shows none', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/guests')
  const row = (name) => page.getByRole('row').filter({ has: page.getByRole('link', { name, exact: true }) })
  const b = row('shop1').getByTestId('tier-badge')
  await expect(b).toHaveText('T1 untagged')
  await expect(b).toHaveAttribute('data-tier', '1')
  await expect(b).toHaveAttribute('data-tagged', 'false')
  await expect(row('render1').getByTestId('tier-badge')).toHaveCount(0)
  await expect(row('render1')).toContainText('not managed')
})

test('Options: set the failover tier; it writes exactly one tier-N tag, keeps the others, and the header follows', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/guests/281')
  await expect(page.getByTestId('vm-tier')).toHaveText('Tier 1 (untagged)')
  await page.goto('/c/acme-lab/guests/281?panel=options')
  const sel = page.getByTestId('opt-tier')
  await expect(sel).toHaveValue('')
  await sel.selectOption('3')
  // typing a tier as a tag is refused: the field sets it
  await page.locator('#opt-tags').fill('prod infra ubuntu tier-2')
  await expect(page.getByText('Tags: set the failover tier with the Failover tier field, not as a tag')).toBeVisible()
  await expect(page.getByTestId('options-save')).toBeDisabled()
  await page.locator('#opt-tags').fill('prod infra ubuntu')
  await page.getByTestId('options-save').click()
  await expect.poll(async () => (await writes(page)).filter((w) => w.path.endsWith('/options')).map((w) => w.body.tags))
    .toEqual([['prod', 'infra', 'ubuntu', 'tier-3']])
  await expect(page.getByTestId('vm-tier')).toHaveText('Tier 3')
})

// N1-01 §D: the Balance panel no longer shows N+1 (per tier, every guest, db1); it shows Proxmox's settings in force.
test('cluster view: the CRS mode in the header and the auto-rebalance settings in force in the Balance panel', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('cluster-crs')).toHaveText('CRS dynamic')
  const b = page.getByTestId('balance-panel')
  await expect(b.getByTestId('balance-settings-line')).toHaveText('Auto-rebalance on · dynamic · threshold 15 % · margin 10 % · hold 30 rounds (5 min)')
  await expect(b).not.toContainText('N+1')
  await expect(b).not.toContainText('db1')
})

test('lab2: the string form of crs (ha=basic) shows basic, auto-rebalance off', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/lab2')
  await expect(page.getByTestId('cluster-crs')).toHaveText('CRS basic')
  await expect(page.getByTestId('balance-panel').getByTestId('balance-settings-line')).toHaveText('Auto-rebalance off · basic')
})

test('held after failure: Start checks the fit (fresh) first, then the normal audited start; the guest leaves the list', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  const p = page.getByTestId('held-panel')
  await expect(p.getByTestId('held-row')).toHaveCount(2)
  const w2 = p.locator('[data-testid=held-row][data-sid="vm:281"]')
  await expect(w2).toContainText('build1')
  await expect(w2.getByTestId('tier-badge')).toHaveText('T3')
  await expect(w2).toContainText('after node2 was fenced')
  await expect(w2.getByTestId('held-fit')).toHaveText('fits')
  await w2.getByTestId('held-start').click()
  const c = w2.getByTestId('held-confirm')
  await expect(c).toContainText('Start build1?')
  await expect(c).toContainText('It fits now: CRS rebalance-on-start picks the node')
  // the fit check read Proxmox now, before asking
  expect((await calls(page)).some((x) => x.path.endsWith('/cluster/tiers/held?fresh=1'))).toBe(true)
  await c.getByRole('button', { name: 'Start', exact: true }).click()
  await expect.poll(async () => (await writes(page)).filter((x) => x.path.endsWith('/power')).map((x) => [x.path, x.body.action]))
    .toEqual([[expect.stringMatching(/\/vms\/node3\/281\/power$/), 'start']])
  await expect(p.getByTestId('held-row')).toHaveCount(1)
})

test('held after failure: when it does not fit, Start asks "anyway" and says it overcommits', async ({ page }) => {
  await signIn(page)
  await page.goto('/__mock/held?fit=no')
  await page.goto('/c/acme-lab')
  const row = page.locator('[data-testid=held-row][data-sid="vm:231"]')
  await expect(row.getByTestId('held-fit')).toHaveText('does not fit')
  await row.getByTestId('held-start').click()
  const c = row.getByTestId('held-confirm')
  await expect(c).toContainText('Start demo1 anyway?')
  await expect(c).toContainText('Starting it overcommits the node')
  await c.getByRole('button', { name: 'Cancel' }).click()
  expect((await writes(page)).filter((x) => x.path.endsWith('/power'))).toEqual([])
})

test('held after failure: the text promises nothing in dry run, nor when the HA master failed', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('held-intro')).toContainText('With --enforce, tierguard keeps off')
  await expect(page.getByTestId('held-intro')).toContainText('none if it was HA master')
  await expect(page.getByTestId('held-intro')).toContainText('In dry run, its default, it only logs')
})

test('held after failure: a held container is started by its own route (LXC-01)', async ({ page }) => {
  await signIn(page)
  await page.goto('/__mock/held?ct=1')
  await page.goto('/c/acme-lab')
  const p = page.getByTestId('held-panel')
  await expect(p.getByTestId('held-row')).toHaveCount(3)
  const ct = p.locator('[data-testid=held-row][data-sid="ct:313"]')
  await expect(ct).not.toContainText('ha-manager')
  await ct.getByTestId('held-start').click()
  await expect(ct.getByTestId('held-confirm')).toContainText('Start wiki1?')
  const sent = page.waitForRequest((r) => r.method() === 'POST')
  await ct.getByTestId('held-confirm').getByRole('button', { name: 'Start', exact: true }).click()
  const r = await sent
  expect([new URL(r.url()).pathname, r.postDataJSON()]).toEqual(['/api/v1/clusters/acme-lab/cts/node1/313/power', { action: 'start' }])
  expect((await r.response()).status()).toBe(202)
  await expect(p.locator('[data-testid=held-row][data-sid="ct:313"]')).toHaveCount(0)
  await expect(p.locator('[data-testid=held-row][data-sid="vm:281"]').getByTestId('held-start')).toHaveCount(1)
})

test('held after failure: a viewer sees the list, and Start says why it cannot', async ({ page }) => {
  await signIn(page, { role: 'viewer' })
  await page.goto('/c/acme-lab')
  const row = page.locator('[data-testid=held-row][data-sid="vm:281"]')
  await expect(row.getByTestId('held-start')).toHaveAttribute('aria-disabled', 'true')
  await expect(row.getByTestId('held-reason')).not.toBeEmpty()
  await row.getByTestId('held-start').click({ force: true })
  await expect(row.getByTestId('held-confirm')).toHaveCount(0)
  expect((await calls(page)).some((x) => x.path.includes('fresh=1'))).toBe(false)
})

test('screens: tiers and held (light and dark)', async ({ page }, info) => {
  test.skip(!process.env.SCREENSHOTS, 'SCREENSHOTS=1 writes docs/screenshots')
  await signIn(page)
  for (const theme of ['light', 'dark']) {
    await setTheme(page, theme)
    await page.goto('/c/acme-lab')
    await page.getByTestId('held-panel').screenshot({ path: `docs/screenshots/tier01-held-${theme}.png` })
    await page.getByTestId('balance-panel').screenshot({ path: `docs/screenshots/tier01-balance-${theme}.png` })
  }
  void info
})
