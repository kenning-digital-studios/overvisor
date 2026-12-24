// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: Balancing settings (the Balance panel's side panel) and per-guest automatic rebalancing on the HA page.
// The pve build against the mock API (e2e/mock-api.mjs + mock-bal01.mjs). One session per test.
// SCREENSHOTS=1 also writes docs/screenshots/bal01-*.png (light and dark).
import { expect, panel, rowMenuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

async function openSettings(page) {
  await page.goto('/c/acme-lab')
  await page.getByTestId('balance-settings-open').click()
  const p = page.getByTestId('balance-settings')
  await expect(p.getByTestId('crs-section')).toBeVisible()
  return p
}

test('admin: CRS values, live imbalance next to the threshold, hold time, kept unknown key; save with before → after', async ({ page }) => {
  await signIn(page)
  const p = await openSettings(page)
  await expect(p.getByTestId('crs-mode-dynamic')).toBeChecked()
  await expect(p.getByTestId('crs-auto')).toBeChecked()
  await expect(p.getByTestId('crs-threshold')).toHaveValue('15')
  await expect(p.getByTestId('crs-margin')).toHaveValue('10')
  await expect(p.getByTestId('crs-hold')).toHaveValue('30')
  await expect(p.getByTestId('crs-hold-time')).toHaveText('≈ 5 min (one round ≈ 10 s)')
  await expect(p.getByTestId('crs-method')).toHaveValue('default')
  await expect(p.getByTestId('crs-on-start')).toBeChecked()
  await expect(p.getByTestId('crs-imbalance')).toHaveText('Imbalance: 6 % now, acts above 15 %')
  await expect(p.getByTestId('crs-unknown')).toContainText('ha-future-knob=7')
  await expect(p.getByTestId('crs-save')).toBeDisabled()

  await p.getByTestId('crs-threshold').fill('20')
  await expect(p.getByTestId('crs-imbalance')).toHaveText('Imbalance: 6 % now, acts above 20 %')
  await p.getByTestId('crs-hold').fill('6')
  await expect(p.getByTestId('crs-hold-time')).toHaveText('≈ 1 min (one round ≈ 10 s)')
  await p.getByTestId('crs-method').selectOption('topsis')
  await p.getByTestId('crs-save').click()
  const dlg = page.getByTestId('crs-confirm')
  await expect(dlg).toBeVisible()
  const rows = dlg.getByTestId('crs-before-after').locator('tbody tr')
  expect(await rows.evaluateAll((els) => els.map((e) => [...e.children].map((c) => c.textContent)))).toEqual([
    ['Threshold', '15 %', '20 %'], ['Hold duration', '30 rounds', '6 rounds'], ['Method', 'Proxmox default', 'topsis'],
  ])
  await page.getByTestId('confirm-submit').click()
  await expect(dlg).toHaveCount(0)
  const w = (await writes(page)).filter((x) => x.path === '/cluster/balance/crs')
  expect(w).toHaveLength(1)
  expect(w[0].method).toBe('PUT')
  expect(Object.keys(w[0].body).sort()).toEqual(['digest', 'hold_duration', 'method', 'threshold'])
  expect(w[0].body).toMatchObject({ threshold: 20, hold_duration: 6, method: 'topsis' })
  await expect(p.getByTestId('crs-string')).toContainText('ha-auto-rebalance-threshold=20')
  await expect(p.getByTestId('crs-string')).toContainText('ha-future-knob=7')
  await expect(p.getByTestId('crs-save')).toBeDisabled()
})

test('inline notes and errors: basic mode has no balancer, threshold = margin = 0, out of range', async ({ page }) => {
  await signIn(page)
  const p = await openSettings(page)
  await p.getByTestId('crs-mode-basic').check()
  await expect(p.locator('[data-code=basic_no_balancer]')).toContainText('Basic mode has no balancer')
  await expect(p.getByTestId('crs-imbalance')).toContainText('basic mode does not rebalance')
  await p.getByTestId('crs-mode-static').check()
  await expect(p.locator('[data-code=basic_no_balancer]')).toHaveCount(0)
  await p.getByTestId('crs-threshold').fill('0')
  await p.getByTestId('crs-margin').fill('0')
  await expect(p.locator('[data-code=zero_threshold_margin]')).toContainText('Proxmox issues no rebalancing move')
  await p.getByTestId('crs-threshold').fill('101')
  await expect(p.getByTestId('crs-section')).toContainText('0–100 %, at most one decimal')
  await expect(p.getByTestId('crs-save')).toBeDisabled()
  await p.getByTestId('crs-auto').uncheck()
  await expect(p.getByTestId('crs-off-note')).toBeVisible()
  // no tooltips anywhere in the panel: every explanation is text on the page
  await expect(p.locator('[role=tooltip]')).toHaveCount(0)
})

test('compare-and-set: a change made elsewhere is refused and the current values can be loaded', async ({ page }) => {
  await signIn(page)
  const p = await openSettings(page)
  await page.request.get('/__mock/crs?threshold=25')
  await p.getByTestId('crs-margin').fill('12')
  await p.getByTestId('crs-save').click()
  await page.getByTestId('confirm-submit').click()
  await expect(p.getByTestId('crs-conflict')).toContainText('changed since you opened them')
  expect((await writes(page)).filter((x) => x.path === '/cluster/balance/crs')).toEqual([])
  await p.getByTestId('crs-conflict').getByRole('button', { name: 'Load the current values' }).click()
  await expect(p.getByTestId('crs-threshold')).toHaveValue('25')
  await expect(p.getByTestId('crs-margin')).toHaveValue('10')
})

// N1-01 §D removed the rating parameters (and the TIER-01 reserve note that followed them) from Balancing settings.

test('viewer: the same values, read-only, with the reason; nothing to save', async ({ page }) => {
  await signIn(page, 'viewer')
  const p = await openSettings(page)
  await expect(p.getByTestId('crs-readonly')).toHaveText('Read-only: Needs overvisor-admins')
  await expect(p.getByTestId('crs-threshold')).toHaveValue('15')
  await expect(p.getByTestId('crs-threshold')).toBeDisabled()
  await expect(p.getByTestId('crs-save')).toHaveCount(0)
  await expect(p.getByTestId('params-section')).toHaveCount(0)  // N1-01 §D
  await expect(p.getByTestId('crs-imbalance')).toHaveText('Imbalance: 6 % now, acts above 15 %')
})

test('admin without the ops token: CRS read-only with why; no rating parameters (N1-01)', async ({ page }) => {
  await signIn(page, 'admin-nowrites')
  const p = await openSettings(page)
  await expect(p.getByTestId('crs-readonly')).toContainText('ops token')
  await expect(p.getByTestId('crs-save')).toHaveCount(0)
  await expect(p.getByTestId('params-section')).toHaveCount(0)
})

test('HA page: an auto-rebalance column and filter; the change dialog writes auto_rebalance through the HA route', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  const rows = page.getByTestId('ha-resource-row')
  await expect(rows).toHaveCount(21)
  await expect(page.locator('[data-testid=ha-resource-row][data-sid="vm:210"]').getByTestId('ha-auto-cell')).toHaveText('kept out')
  await expect(page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]').getByTestId('ha-auto-cell')).toHaveText('may move')
  await page.getByTestId('ha-auto-filter').selectOption('no')
  await expect(rows).toHaveCount(1)
  await page.getByTestId('ha-auto-filter').selectOption('yes')
  await expect(rows).toHaveCount(20)
  await page.getByTestId('ha-auto-filter').selectOption('all')
  await (await rowMenuItem(page, page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]'), 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await expect(dlg.getByTestId('ha-auto-rebalance-input')).toBeChecked()
  await expect(dlg).toContainText('May be moved by automatic rebalancing')
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg).toHaveCount(0)
  const w = (await writes(page)).filter((x) => x.path.startsWith('/cluster/ha/resources/'))
  expect(w.at(-1)).toMatchObject({ method: 'PUT', body: { auto_rebalance: false } })
  await expect(page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]').getByTestId('ha-auto-cell')).toHaveText('kept out')
  // review F1: only the changed field and the digest are sent; a dialog with nothing changed sends nothing at all
  expect(Object.keys(w.at(-1).body).sort()).toEqual(['auto_rebalance', 'digest'])
  const before = (await writes(page)).length
  await (await rowMenuItem(page, page.locator('[data-testid=ha-resource-row][data-sid="vm:245"]'), 'ha-row-menu', 'ha-row-change')).click()
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog')).toHaveCount(0)
  expect((await writes(page)).length).toBe(before)
  // a state change sends the state only
  await (await rowMenuItem(page, page.locator('[data-testid=ha-resource-row][data-sid="vm:245"]'), 'ha-row-menu', 'ha-row-change')).click()
  await page.getByTestId('ha-state-ignored').check()
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog')).toHaveCount(0)
  expect(Object.keys((await writes(page)).at(-1).body).sort()).toEqual(['digest', 'state'])
})

test('HA dialog (review F1): starts from the config as it is now, not the page copy, and sends only the change and its digest', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  await expect(page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]')).toBeVisible()
  // someone else sets vm:214 to ignored while this page is open
  const r = await page.request.put('/api/v1/cluster/ha/resources/vm:214', { data: { state: 'ignored' }, headers: { 'X-Overvisor-Intent': '1' } })
  expect(r.ok()).toBe(true)
  await (await rowMenuItem(page, page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]'), 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await expect(dlg.getByTestId('ha-state-ignored')).toBeChecked()
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg).toHaveCount(0)
  expect((await writes(page)).at(-1)).toEqual({ method: 'PUT', path: '/cluster/ha/resources/vm%3A214', body: { auto_rebalance: false, digest: 'f'.repeat(40) } })
})

test('HA dialog (re-review N1): a failed read of the HA settings is shown with a retry, and nothing is saved until it works', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  const row = page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]')
  await expect(row).toBeVisible()
  const fail = (route) => (route.request().method() === 'GET' ? route.fulfill({ status: 503, json: { error: 'upstream', detail: 'Proxmox did not answer' } }) : route.continue())
  const isList = (u) => new URL(u).pathname.endsWith('/cluster/ha/resources')
  await page.route(isList, fail)
  const before = (await writes(page)).length
  await (await rowMenuItem(page, row, 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await expect(dlg.getByTestId('ha-read-error')).toContainText('could not be read (Proxmox did not answer)')
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg.getByTestId('ha-read-error')).toContainText('Not saved.')
  expect((await writes(page)).length).toBe(before)
  // an answer without a digest is refused the same way
  await page.unroute(isList, fail)
  const noDigest = async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    const r = await route.fetch()
    const j = await r.json()
    for (const x of j.data ?? []) delete x.digest
    return route.fulfill({ response: r, json: j })
  }
  await page.route(isList, noDigest)
  await dlg.getByTestId('ha-read-retry').click()
  await expect(dlg.getByTestId('ha-read-error')).toContainText('the answer has no digest')
  await page.unroute(isList, noDigest)
  await dlg.getByTestId('ha-read-retry').click()
  await expect(dlg.getByTestId('ha-read-error')).toHaveCount(0)
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg).toHaveCount(0)
  expect((await writes(page)).at(-1).body).toEqual({ auto_rebalance: false, digest: 'f'.repeat(40) })
})

test('VM page HA panel says whether automatic rebalancing may move it; its dialog has the checkbox off for erp1', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/210?panel=ha')
  await expect(panel(page).getByTestId('ha-auto-rebalance')).toContainText('Kept out of automatic rebalancing')
  await panel(page).getByTestId('ha-change').click()
  await expect(page.getByTestId('ha-auto-rebalance-input')).not.toBeChecked()
})

for (const scheme of ['light', 'dark']) {
  test(`screenshots ${scheme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    test.setTimeout(120_000)
    const OUT = 'docs/screenshots'
    await page.setViewportSize({ width: 1920, height: 1080 })
    await setTheme(page, scheme)
    await signIn(page)
    const p = await openSettings(page)
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/bal01-settings-${scheme}.png` })
    await p.getByTestId('crs-mode-basic').check()
    await page.screenshot({ path: `${OUT}/bal01-settings-edit-${scheme}.png` })
    await signIn(page, 'viewer')
    await openSettings(page)
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/bal01-settings-viewer-${scheme}.png` })
    await signIn(page)
    await page.goto('/c/acme-lab/ha')
    await expect(page.getByTestId('ha-resource-row').first()).toBeVisible()
    await page.screenshot({ path: `${OUT}/bal01-ha-${scheme}.png` })
  })
}
