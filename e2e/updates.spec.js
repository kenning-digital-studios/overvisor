// SPDX-License-Identifier: AGPL-3.0-or-later
// Nodes, Updates: the example nodes, the packages, a part that could not be read, the address, a phone and the keyboard.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const API = '**/nodes/updates'
const row = (page, node) => page.locator(`[data-testid=updates-row][data-node=${node}]`)
const cell = (page, node, head) => row(page, node).locator(`[data-cell="${head}"]`)
const axe = async (page) => (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)

/** The example nodes, in the table and in the cards. */
async function exampleNodes(page) {
  await expect(page.getByTestId('updates-row')).toHaveCount(5)
  await expect(cell(page, 'node1', 'Updates')).toHaveText('Up to date')
  await expect(cell(page, 'node1', 'Kernel')).toHaveText('7.0.0-2Current')
  await expect(cell(page, 'node1', 'Proxmox VE')).toHaveText('9.3.2')
  await expect(cell(page, 'node1', 'List refreshed')).toHaveText(/^5 h \d m ago$/)
  await expect(cell(page, 'node2', 'Updates')).toHaveText('None listed')
  await expect(cell(page, 'node2', 'List refreshed')).toHaveText(/^Refresh failed6 h \d m ago$/)
  await expect(cell(page, 'node3', 'Kernel')).toHaveText('Reboot pending7.0.0-1 → 7.0.0-2')
  await expect(cell(page, 'node4', 'Proxmox VE')).toHaveText('9.3.1Mixed')
  await expect(cell(page, 'node4', 'Updates')).toHaveText('4')
  await expect(cell(page, 'node5', 'State')).toHaveText('Offline')
  for (const head of ['Proxmox VE', 'Updates', 'Kernel', 'List refreshed']) await expect(cell(page, 'node5', head)).toHaveText('—')
}

for (const [name, base] of [['the example data', null], ['the live build', LIVE]]) {
  test.describe(name, () => {
    if (base) test.use({ baseURL: base })
    test('the switch, the five nodes, and the address after a reload', async ({ page }) => {
      if (base) await page.goto('/__mock/session?role=viewer')
      await page.goto('/nodes')
      await expect(page.getByTestId('node-card')).toHaveCount(5)
      await page.getByRole('tab', { name: 'Updates' }).click()
      await expect(page).toHaveURL(/\/nodes\?view=updates$/)
      await exampleNodes(page)
      await page.reload()
      await expect(page.getByRole('tab', { name: 'Updates' })).toHaveAttribute('aria-selected', 'true')
      await exampleNodes(page)
      await page.getByRole('tab', { name: 'Overview' }).click()
      await expect(page).toHaveURL(/\/nodes$/)
      await expect(page.getByTestId('node-card')).toHaveCount(5)
    })
  })
}

test.describe('the live build', () => {
  test.use({ baseURL: LIVE })
  test.beforeEach(async ({ page }) => { await page.goto('/__mock/session?role=viewer') })

  test('the packages open and close with the keyboard', async ({ page }) => {
    await page.goto('/nodes?view=updates')
    const button = page.getByRole('button', { name: '4 updates on node4' })
    await button.focus()
    await page.keyboard.press('Enter')
    await expect(button).toHaveAttribute('aria-expanded', 'true')
    const list = page.getByRole('region', { name: 'Updates on node4' })
    await expect(list.getByRole('row')).toHaveText(['PackageInstalledNewOrigin', 'proxmox-kernel-7.07.0.0-17.0.0-2Proxmox', 'proxmox-kernel-7.0.0-2-pve-signed—7.0.0-2Proxmox',
      'pve-manager9.3.19.3.2Proxmox', 'libssl3t643.5.4-1~deb13u13.5.4-1~deb13u2Debian'])
    await page.keyboard.press('Enter')
    await expect(list).toHaveCount(0)
  })

  test('a part that could not be read is not known, and costs its own cell', async ({ page }) => {
    await page.route(API, async (route) => {
      const res = await route.fetch()
      const body = await res.json()
      Object.assign(body.data.nodes[0], { updates: { error: 'PveForbidden' } })
      Object.assign(body.data.nodes[2], { kernel: { running: null, newest_installed: null, state: 'unknown' }, refreshed: { at: null, ok: null }, pve: null, maintenance: null })
      body.data.nodes[3].updates.count = 312
      await route.fulfill({ response: res, json: body })
    })
    await page.goto('/nodes?view=updates')
    await expect(cell(page, 'node1', 'Updates')).toHaveText('Not knownNot permitted')
    await expect(cell(page, 'node1', 'Kernel')).toHaveText('7.0.0-2Current')
    for (const head of ['Proxmox VE', 'Kernel', 'List refreshed']) await expect(cell(page, 'node3', head)).toHaveText('Not known')
    await expect(cell(page, 'node3', 'Updates')).toHaveText('None listed')
    await expect(cell(page, 'node3', 'State')).toHaveText('OnlineMaintenance not known')
    await page.getByRole('button', { name: '312 updates on node4' }).click()
    await expect(page.getByTestId('updates-packages')).toContainText('4 of 312 shown')
  })

  test('without an answer there is no table; an old answer says so', async ({ page }) => {
    let mode = 'fail'
    await page.route(API, async (route) => {
      if (mode === 'fail') return route.fulfill({ status: 503, json: { error: 'cluster_unreachable' } })
      const res = await route.fetch()
      return route.fulfill({ response: res, json: { ...(await res.json()), stale: true } })
    })
    await page.goto('/nodes?view=updates')
    await expect(page.getByRole('alert')).toContainText('The updates of the nodes could not be read: Cluster unreachable')
    await expect(page.getByTestId('updates-row')).toHaveCount(0)
    mode = 'stale'
    await page.reload()
    await expect(page.getByTestId('fw-stale')).toContainText('Proxmox did not answer the last time')
    await expect(page.getByTestId('updates-row')).toHaveCount(5)
  })

  test('it asks every 60 s, and only while it is open', async ({ page }) => {
    let asked = 0
    await page.route(API, (route) => { asked++; return route.continue() })
    await page.clock.install()
    await page.goto('/nodes')
    await expect(page.getByTestId('node-card')).toHaveCount(5)
    await page.clock.runFor(130_000)
    expect(asked).toBe(0)
    await page.getByTestId('nodes-view-updates').click()
    await expect(page.getByTestId('updates-row')).toHaveCount(5)
    expect(asked).toBe(1)
    await page.clock.runFor(59_000)
    expect(asked).toBe(1)
    await page.clock.runFor(2_000)
    await expect.poll(() => asked).toBe(2)
    await page.getByTestId('nodes-view-overview').click()
    await expect(page.getByTestId('node-card')).toHaveCount(5)
    await page.clock.runFor(130_000)
    expect(asked).toBe(2)
  })

  for (const theme of ['light', 'dark']) {
    for (const width of [1440, 390]) {
      test(`${theme}, ${width} px: readable, nothing scrolls sideways, and the pictures`, async ({ page }) => {
        await page.setViewportSize({ width, height: width === 390 ? 844 : 700 })
        await setTheme(page, theme)
        await page.goto('/nodes?view=updates')
        await exampleNodes(page)
        await page.getByTestId('updates-toggle').click()
        await expect(page.getByTestId('updates-packages')).toBeVisible()
        for (const el of ['html', 'main', '[data-testid=updates-packages]', ...(width === 1440 ? ['[data-scroll-region=x]'] : [])]) {
          expect(await page.locator(el).first().evaluate((x) => x.scrollWidth - x.clientWidth), el).toBeLessThanOrEqual(1)
        }
        expect(await axe(page)).toEqual([])
        await page.evaluate(() => window.scrollTo(0, 0))
        if (process.env.UPDATES_SHOTS) await page.screenshot({ path: `${process.env.UPDATES_SHOTS}/updates-${theme}-${width}.png`, fullPage: true })
      })
    }
  }
})
