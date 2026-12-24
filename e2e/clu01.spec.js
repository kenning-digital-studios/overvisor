// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: many clusters. The pve build against the mock API (e2e/mock-api.mjs + mock-clu01.mjs): acme-lab (the
// example data), lab2 (read-only: no ops token) and, with ?set=three, edge (unreachable). One session per test.
// SCREENSHOTS=1 also writes docs/screenshots/clu01-*.png (light and dark).
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, { role = 'admin', set = 'two' } = {}) {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto(`/__mock/clusters?set=${set}`)
}
const calls = async (page) => (await page.request.get('/__mock/calls')).json()
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

test('home: the Clusters page, one card per cluster, most attention first; the unreachable one says why', async ({ page }) => {
  await signIn(page, { set: 'three' })
  await page.goto('/')
  await expect(page).toHaveURL(/\/$/)
  await expect(page.getByRole('heading', { level: 1, name: 'Clusters' })).toBeVisible()
  const cards = page.getByTestId('cluster-card')
  await expect(cards).toHaveCount(3)
  // edge cannot be reached, so it needs attention most; then acme-lab (a firing alert), then lab2.
  expect(await cards.evaluateAll((els) => els.map((e) => e.dataset.cluster))).toEqual(['edge', 'acme-lab', 'lab2'])
  const edge = page.locator('[data-testid=cluster-card][data-cluster=edge]')
  await expect(edge.getByTestId('card-problem')).toContainText('Unreachable: no endpoint answered')
  await expect(edge.getByRole('link')).toHaveCount(0)  // nothing to open
  const home = page.locator('[data-testid=cluster-card][data-cluster=acme-lab]')
  // N1-01 §D: Proxmox's balance state, not a score
  await expect(home.getByTestId('card-grade')).toHaveText('Balance · Balanced')
  await expect(home.getByTestId('card-grade')).toHaveAttribute('aria-label', 'Balance · Balanced: 6.0 % · at or below 15 %')
  await expect(home.getByTestId('card-quorum')).toContainText('5 of 5 nodes online')
  await expect(home.getByTestId('card-alerts')).toContainText('1 firing')
  // N1-01 B: N+1 reaches the card only as the monitoring's alerts, one line each
  await expect(home.getByTestId('card-n1-alerts').getByRole('listitem')).toHaveText(['If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)'])
  await expect(home.getByTestId('card-nplus1')).toHaveCount(0)
  await expect(page.locator('[data-testid=cluster-card][data-cluster=lab2]').getByTestId('card-n1-alerts')).toHaveCount(0)
  const lab2 = page.locator('[data-testid=cluster-card][data-cluster=lab2]')
  await expect(lab2.getByTestId('card-grade')).toHaveText('Balance · Unknown')
  await expect(lab2.getByTestId('card-readonly')).toHaveText('Read-only: no ops token for lab2 in clusters.json')
  await lab2.getByRole('link').click()
  await expect(page).toHaveURL(/\/c\/lab2$/)
  await expect(page.getByTestId('cluster-view')).toHaveAttribute('data-cluster', 'lab2')
})

test('home with one cluster goes straight to its cluster view', async ({ page }) => {
  await signIn(page, { set: 'one' })
  await page.goto('/')
  await expect(page).toHaveURL(/\/c\/acme-lab$/)
  await expect(page.getByTestId('cluster-header')).toContainText('acme-lab')
})

test('switcher: every cluster with its status dot, then All clusters; no tooltips; the nav follows the cluster', async ({ page }) => {
  await signIn(page, { set: 'three' })
  await page.goto('/c/acme-lab/guests')
  const sw = page.getByTestId('cluster-switcher')
  await expect(sw).toContainText('acme-lab')
  await expect(page.getByTestId('topbar-grade')).toHaveText('Balanced')
  await sw.click()
  const menu = page.getByTestId('cluster-switcher-menu')
  await expect(menu).toBeVisible()
  const items = menu.getByTestId('switcher-item')
  expect(await items.evaluateAll((els) => els.map((e) => [e.dataset.cluster, e.dataset.health]))).toEqual([['acme-lab', 'ok'], ['lab2', 'ok'], ['edge', 'down']])
  await expect(menu.getByTestId('switcher-all')).toContainText('All clusters')
  await expect(items.nth(2)).toContainText('Unreachable: no endpoint answered')
  // CLU-01 (feedback: "Remove the pop-up help on the drop-down menus"): hovering an item shows no tooltip.
  await items.nth(1).hover()
  await page.waitForTimeout(700)
  await expect(page.getByRole('tooltip')).toHaveCount(0)
  await items.nth(1).click()
  await expect(page).toHaveURL(/\/c\/lab2$/)
  await expect(page.getByTestId('topbar-grade')).toHaveText('Unknown')
  const nav = page.getByRole('navigation', { name: 'Main' })
  await expect(nav.getByRole('link', { name: 'Guests' })).toHaveAttribute('href', '/c/lab2/guests')
  await expect(nav.getByRole('link', { name: 'Nodes' })).toHaveAttribute('href', '/c/lab2/nodes')
  await nav.getByRole('link', { name: 'Guests' }).click()
  await expect(page.getByTestId('guest-table')).toContainText('runner1')
  await expect(page.getByTestId('guest-table')).not.toContainText('erp1')
  // every read went to lab2's routes
  const lab2Reads = (await calls(page)).filter((c) => c.path.startsWith('/api/v1/clusters/lab2/'))
  expect(lab2Reads.length).toBeGreaterThan(3)
  await page.getByTestId('cluster-switcher').click()
  await page.getByTestId('switcher-all').click()
  await expect(page).toHaveURL(/\/clusters$/)
  await expect(page.getByTestId('cluster-card')).toHaveCount(3)
})

test('guests: All clusters mode lists every cluster with a Cluster column', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/guests')
  await page.getByTestId('guests-scope-all').click()
  await expect(page).toHaveURL(/scope=all/)
  const t = page.getByTestId('all-guests-table')
  await expect(t).toBeVisible()
  await expect(t.getByRole('columnheader', { name: 'Cluster' })).toBeVisible()
  const lab2Row = t.locator('tr[data-cluster=lab2]').filter({ hasText: 'runner1' })
  await expect(lab2Row).toHaveCount(1)
  await expect(t.locator('tr[data-cluster=acme-lab]').filter({ hasText: 'erp1' })).toHaveCount(1)
  await expect(lab2Row.getByRole('link', { name: 'runner1' })).toHaveAttribute('href', '/c/lab2/guests/201')
  await lab2Row.getByRole('link', { name: 'runner1' }).click()
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
  await expect(page.getByTestId('vm-header')).toContainText('VMID 201')
})

test('search covers every cluster and shows the cluster on each result', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/guests')
  await expect(page.getByTestId('guest-table')).toBeVisible()
  await page.getByTestId('open-search').click()
  const box = page.getByRole('combobox', { name: 'Search guests, nodes and storage' })
  await box.fill('runner1')
  const results = page.getByRole('listbox', { name: 'Results' }).getByRole('option')
  await expect(results.first()).toContainText('runner1')
  await expect(results.first()).toContainText('lab2')
  await box.fill('erp1')
  await expect(results.first()).toContainText('acme-lab')
  await box.fill('runner1')
  await expect(results.first()).toContainText('lab2')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
})

// 1920×1080 "browser chrome included": a maximised browser leaves about 940 px of page; both are checked.
for (const height of [1080, 940]) {
  test(`cluster view fits 1920×${height} without scrolling (acme-lab)`, async ({ page }) => {
    await page.setViewportSize({ width: 1920, height })
    await signIn(page)
    await page.goto('/c/acme-lab')
    await expect(page.getByTestId('cluster-chart-cpu').locator('svg.recharts-surface')).toBeVisible()
    await expect(page.getByTestId('cluster-node-row')).toHaveCount(5)
    await expect(page.getByTestId('balance-nodes').locator('tbody tr')).toHaveCount(5)
    const { sh, ih } = await page.evaluate(() => ({ sh: document.scrollingElement.scrollHeight, ih: window.innerHeight }))
    expect(sh).toBeLessThanOrEqual(ih)
  })
}

test('cluster view: header, aggregates, charts by period, node table', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  const h = page.getByTestId('cluster-header')
  await expect(h.getByRole('heading', { level: 1 })).toHaveText('acme-lab')
  await expect(h).toContainText('Head office')
  await expect(page.getByTestId('cluster-quorum')).toHaveText('Quorate')
  await expect(page.getByTestId('cluster-versions')).toHaveText('Proxmox VE 9.3.1')
  await expect(page.getByTestId('cluster-crs')).toHaveText('CRS dynamic')
  await expect(page.getByTestId('cluster-ha-master')).toHaveText('HA master node2')
  await expect(page.getByTestId('header-grade')).toHaveText('Balance · Balanced')
  await expect(page.getByTestId('agg-nodes')).toContainText('5 of 5 online')
  await expect(page.getByTestId('agg-cpu')).toContainText('192 cores')
  await expect(page.getByTestId('agg-mem')).toContainText('of 608.0 GiB')
  await expect(page.getByTestId('agg-storage')).toContainText('shared (counted once)')
  await expect(page.getByTestId('agg-storage')).toContainText('PBS')
  await expect(page.getByTestId('agg-guests')).toContainText('23 running')
  await expect(page.getByTestId('agg-guests')).toContainText('21 HA')
  await expect(page.getByTestId('agg-alerts')).toContainText('1 firing')
  await expect(page.getByTestId('agg-backups')).toContainText('2 not backed up')
  for (const tf of ['day', 'week', 'hour']) {
    await page.getByTestId(`tf-${tf}`).click()
    await expect(page.getByTestId(`tf-${tf}`)).toHaveAttribute('aria-checked', 'true')
    await expect(page.getByTestId('cluster-chart-mem').locator('svg.recharts-surface')).toBeVisible()
    expect((await calls(page)).some((c) => c.path === `/api/v1/clusters/acme-lab/cluster/rrd?timeframe=${tf}`)).toBe(true)
  }
  const row = page.locator('[data-testid=cluster-node-row][data-node=node2]')
  await expect(row).toContainText('HA master')
  await expect(row.locator('svg[role=img]')).toHaveCount(3)  // the CPU, memory and load small charts
  // Cluster ▾: Maintenance on a node…, Open HA, Open Activity, Open Backups; reasons inline, no tooltips.
  await page.getByTestId('menu-cluster').click()
  const m = page.getByTestId('menu-cluster-menu')
  await expect(m.getByTestId('cluster-maint-node')).toHaveCount(5)
  await expect(m.getByTestId('cluster-backups')).toContainText('2 without a backup in 36 h')
  await m.getByTestId('cluster-backups').click()
  // BKP-01: the entry opens the Backups page (the side panel is gone)
  await expect(page).toHaveURL(/\/c\/acme-lab\/backups$/)
  await expect(page.locator('[data-testid=backups-guest][data-vmid="290"]')).toContainText('render1')
  await page.goto('/c/acme-lab')
  await page.getByTestId('menu-cluster').click()
  await m.getByTestId('cluster-open-ha').click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/ha$/)
})

// N1-01 §D removed the rating's explanation, its N+1 and db1 sections and the suggestions: e2e/n101.spec.js covers
// the Balance panel now.

test('old URLs redirect to the default cluster, keeping the query', async ({ page }) => {
  await signIn(page)
  for (const [from, to] of [
    ['/guests', '/c/acme-lab/guests'], ['/guests/218?panel=cpu', '/c/acme-lab/guests/218?panel=cpu'], ['/nodes/node4', '/c/acme-lab/nodes/node4'],
    ['/storage?q=scratch', '/c/acme-lab/storage?q=scratch'], ['/ha', '/c/acme-lab/ha'], ['/activity', '/c/acme-lab/activity'],
  ]) {
    await page.goto(from)
    await expect(page).toHaveURL(new RegExp(`${to.replace(/[?]/g, '\\?')}$`))
  }
})

test('a read-only cluster disables every change with its reason; the API is never asked', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/lab2')
  await expect(page.getByTestId('cluster-readonly')).toHaveText('Read-only: no ops token for lab2 in clusters.json')
  // UI-02b: backups are listed with the ops token; without one the card says so instead of "not backed up"
  await expect(page.getByTestId('agg-backups')).toContainText('Unknown')
  await expect(page.getByTestId('agg-backups')).toContainText('ops token')
  // node row menu: every change says why, inline
  const row = page.locator('[data-testid=cluster-node-row][data-node=lab-a]')
  await row.getByTestId('node-row-menu').click()
  const menu = page.getByTestId('node-row-menu-menu')
  for (const id of ['row-maint', 'row-reboot', 'row-shutdown']) {
    await expect(menu.getByTestId(id)).toHaveAttribute('aria-disabled', 'true')
    await expect(menu.getByTestId(id)).toContainText('Read-only: no ops token for lab2 in clusters.json')
  }
  await page.keyboard.press('Escape')
  // a VM of lab2: the power controls are disabled with that reason
  await page.goto('/c/lab2/guests/201')
  await expect(page.getByTestId('vm-header')).toContainText('VMID 201')
  await page.getByTestId('menu-power').click()
  const p = page.getByTestId('menu-power-menu')
  await expect(p.locator('[role=menuitem][aria-disabled=true]').first()).toBeVisible()
  expect(await p.locator('[role=menuitem]:not([aria-disabled])').count()).toBe(0)
  // runner1 runs, so Shut down is not refused for its state: the reason it gives is the cluster's (in a tooltip on the
  // VM page's menus today; under the item once UI-02b's menus without pop-ups are merged: either way it is shown)
  await p.locator('[role=menuitem]').filter({ hasText: 'Shut down' }).first().hover()
  await expect(page.getByText('Read-only: no ops token for lab2 in clusters.json').first()).toBeVisible()
  expect((await calls(page)).filter((c) => c.method !== 'GET')).toEqual([])
})

test('phone width: the Clusters page and the cluster view do not scroll sideways', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page, { set: 'three' })
  for (const path of ['/', '/c/acme-lab', '/c/acme-lab/guests']) {
    await page.goto(path)
    await expect(page.locator('main')).not.toBeEmpty()
    await page.waitForTimeout(400)
    const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
    expect(over, path).toBeLessThanOrEqual(0)
  }
})

test('phone width: every tab of the menu is in sight, and from 640 px the menu is one row', async ({ page }) => {
  await signIn(page, { set: 'three' })
  const nav = page.getByRole('navigation', { name: 'Main' })
  const tops = () => nav.getByRole('link').evaluateAll((els) => new Set(els.map((el) => el.offsetTop)).size)
  for (const width of [320, 390, 639]) {
    await page.setViewportSize({ width, height: 844 })
    await page.goto('/c/acme-lab')
    await expect(nav.getByRole('link')).toHaveCount(7)
    for (const link of await nav.getByRole('link').all()) await expect(link).toBeInViewport({ ratio: 1 })
    expect(await nav.evaluate((el) => el.scrollWidth - el.clientWidth), `${width}`).toBeLessThanOrEqual(0)
    if (width === 390) expect(await tops()).toBe(2)
  }
  await page.setViewportSize({ width: 640, height: 844 })
  expect(await tops()).toBe(1)
})

for (const scheme of ['light', 'dark']) {
  test(`screenshots ${scheme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    test.setTimeout(120_000)
    const OUT = 'docs/screenshots'
    await page.setViewportSize({ width: 1920, height: 1080 })
    await setTheme(page, scheme)
    await signIn(page, { set: 'two' })
    await page.goto('/')
    await expect(page.getByTestId('cluster-card')).toHaveCount(2)
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/clu01-clusters-${scheme}.png` })
    await page.goto('/c/acme-lab')
    await expect(page.getByTestId('cluster-chart-cpu').locator('svg.recharts-surface')).toBeVisible()
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/clu01-cluster-view-${scheme}.png` })
    // N1-01 §D: no explanation to open any more (clu01-balance-open-*.png is CLU-01's record; see n101-*.png)
    await page.goto('/c/acme-lab')
    await page.getByTestId('cluster-switcher').click()
    await expect(page.getByTestId('cluster-switcher-menu')).toBeVisible()
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/clu01-switcher-${scheme}.png`, clip: { x: 0, y: 0, width: 1920, height: 540 } })
    await page.keyboard.press('Escape')
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/c/acme-lab')
    await expect(page.getByTestId('cluster-header')).toBeVisible()
    await page.screenshot({ path: `${OUT}/clu01-phone-cluster-view-${scheme}.png`, fullPage: true })
    await page.goto('/')
    await expect(page.getByTestId('cluster-card')).toHaveCount(2)
    await page.screenshot({ path: `${OUT}/clu01-phone-clusters-${scheme}.png`, fullPage: true })
  })
}

test('alerts: without an Alertmanager the tile and the card say what to set; when it does not answer, Unknown', async ({ page }) => {
  const off = { configured: false, count: 0, vuln: 0, error: null, firing: [] }
  const down = { configured: true, count: 0, vuln: 0, error: 'ConnectError', firing: [] }
  const failed = { configured: null, count: null, error: 'TypeError' }
  let alerts = off
  await page.route('**/api/v1/**/cluster/overview', async (route) => {
    const res = await route.fetch(); const j = await res.json()
    await route.fulfill({ response: res, json: { ...j, data: { ...j.data, alerts } } })
  })
  await page.route('**/api/v1/clusters', async (route) => {
    const res = await route.fetch(); const j = await res.json()
    for (const c of j.data) if (c.summary) Object.assign(c.summary, { alerts: alerts.count, alerts_error: alerts.error, alerts_configured: alerts.configured })
    await route.fulfill({ response: res, json: j })
  })
  await page.goto('/__mock/clusters?set=two')
  for (const [a, value, sub] of [[off, 'Not set up', 'Set OVERVISOR_ALERTS_URL'], [down, 'Unknown', 'Alertmanager not reachable'], [failed, 'Unknown', 'Alertmanager not reachable']]) {
    alerts = a
    for (const [url, id] of [['/c/acme-lab', 'agg-alerts'], ['/', 'card-alerts']]) {
      await page.goto(url)
      const box = page.getByTestId(id).first()
      await expect(box).toContainText(value)
      await expect(box).toContainText(sub)
      await expect(box).not.toContainText(/Nothing firing|None/)
    }
  }
  // the setting's name is never cut off
  alerts = off
  for (const width of [1920, 1280, 390]) {
    await page.setViewportSize({ width, height: 900 })
    for (const [url, id] of [['/c/acme-lab', 'agg-alerts'], ['/', 'card-alerts']]) {
      await page.goto(url)
      const text = page.getByTestId(id).first().getByText('Set OVERVISOR_ALERTS_URL')
      await expect(text).toBeVisible()
      expect(await text.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
    }
  }
})
