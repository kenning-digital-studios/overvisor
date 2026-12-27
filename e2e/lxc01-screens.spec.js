// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: LXC-01's screenshots of the container page and the dialogs of its actions (1440 px, light and dark, and some narrow) from the example cluster:
//   SCREENSHOTS=1 npx playwright test e2e/lxc01-screens.spec.js
import { expect, setTheme, test } from './helpers'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })

const SHOTS = [['overview', '/guests/312'], ['resources', '/guests/312/resources'], ['not-managed', '/guests/315'], ['template', '/guests/314']]
for (const scheme of ['light', 'dark']) {
  test(`container page ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.request.get('/__mock/session?role=admin')
    const shot = async (name, url) => {
      await page.goto(url)
      await expect(page.locator('[data-testid^="ct-chip-"]').first()).toBeVisible()
      await expect(page.locator('main').getByText('Loading…')).toHaveCount(0)
      if (name === 'overview' || name === 'not-managed') await expect(page.locator('.recharts-surface').first()).toBeVisible()
      await page.mouse.move(0, 0)
      await page.waitForTimeout(400) // Console has turned to the main colour
      await page.screenshot({ path: `docs/screenshots/lxc01-${name}-${scheme}.png`, fullPage: true })
    }
    for (const [name, url] of SHOTS) await shot(name, url)
    await page.setViewportSize({ width: 390, height: 844 })
    await shot('narrow', '/guests/315/resources')
  })
}

/** What HA and maintenance say of a container that restarts, or that cannot move. */
for (const scheme of ['light', 'dark']) {
  test(`HA and maintenance ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.request.get('/__mock/session?role=admin')
    const done = async (name, ready) => {
      await expect(page.getByTestId(ready)).toBeVisible()
      await expect(page.locator('main').getByText('Loading…')).toHaveCount(0)
      await page.mouse.move(0, 0)
      await page.waitForTimeout(400)
      await page.screenshot({ path: `docs/screenshots/lxc01-${name}-${scheme}.png` })
    }
    const maintenance = async () => { await page.goto('/nodes/node4'); await page.getByTestId('menu-node').click(); await page.getByTestId('maintenance-toggle').click() }
    await maintenance()
    await done('maintenance', 'maintenance-plan')
    await page.goto('/ha')
    await page.getByTestId('ha-add-rule').click()
    await page.getByTestId('rule-id').fill('keep-together')
    await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'ct:311' }).check()
    await done('ha-rule', 'ha-restart-note')
    await page.request.post('/api/v1/clusters/acme-lab/cluster/ha/rules', { headers: { 'X-Overvisor-Intent': '1' }, data: { rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: ['vm:214', 'ct:311'], restart: true } })
    await page.goto('/ha')
    await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
    await page.getByTestId('ha-row-move').click()
    await done('ha-move-along', 'moves-along')
    // a container's own move that takes a VM and another container along (two connected rules), and HA settings that the API asks about
    const send = (path, data, method = 'post') => page.request[method](`/api/v1/clusters/acme-lab/cluster/ha/${path}`, { headers: { 'X-Overvisor-Intent': '1' }, data })
    for (const q of ['disks=san-vm', 'snapshots=0', 'node=node4']) await page.request.get(`/__mock/ct?vmid=312&${q}`)
    await send('resources', { sid: 'ct:312', state: 'started' })
    await send('rules', { rule: 'pair-ci', type: 'resource-affinity', affinity: 'positive', resources: ['vm:214', 'ct:312'], restart: true })
    await page.goto('/guests/311?do=migrate&target=node2')
    await expect(page.locator('.recharts-surface').first()).toBeVisible()
    await page.getByTestId('ha-restart-note').scrollIntoViewIfNeeded()
    await done('move-along', 'ha-restart-note')
    for (const r of ['pair-ci', 'pair']) await send(`rules/${r}`, undefined, 'delete')
    await send('resources/ct%3A311', { state: 'ignored', digest: 'f'.repeat(40) }, 'put')
    await send('rules', { rule: 'ci-node', type: 'node-affinity', resources: ['ct:311'], nodes: [{ node: 'node2' }], strict: true })
    await page.goto('/ha')
    await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
    await page.getByTestId('ha-row-change').click()
    await page.getByTestId('ha-state-started').check()
    await page.getByTestId('ha-save').click()
    await done('ha-settings', 'ha-restart-note')
    await page.keyboard.press('Escape')
    await send('rules/ci-node', undefined, 'delete')
    await send('resources/ct%3A311', { state: 'started', digest: 'f'.repeat(40) }, 'put')
    await send('rules', { rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: ['vm:214', 'ct:311'], restart: true })
    await page.request.get('/__mock/ct?vmid=311&stuck=1')
    await maintenance()
    await done('maintenance-blocked', 'maintenance-blocked')
    await page.setViewportSize({ width: 390, height: 844 })
    await done('maintenance-blocked-narrow', 'maintenance-blocked')
  })
}

/** Phase 2: each dialog and panel, ready to be sent.  */
const DIALOGS = [
  ['move', '/guests/311?do=migrate&target=node2', 'ct-move-text'], ['move-blocked', '/guests/312?do=migrate&target=node2', 'migrate-blockers'],
  ['rollback', '/guests/312?panel=rollback&snap=clean', 'ct-rollback-text'], ['clone', '/guests/312?panel=clone', 'ct-clone-form'],
  ['delete', '/guests/313?panel=delete', 'delete-dialog'], ['restore', '/guests/313?panel=restore', 'backup-row', async (page) => {
    await page.getByTestId('backup-menu').first().click()
    await page.getByTestId('backup-restore').click()
    await page.getByTestId('restore-mode-overwrite').check()
  }],
  ['menu', '/guests/312', 'fact-os', async (page) => { await page.getByTestId('menu-more').click() }],
  ['console', '/guests/312?do=console', 'console-cmode'],
]
for (const scheme of ['light', 'dark']) {
  test(`container dialogs ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.request.get('/__mock/session?role=admin')
    await page.request.get('/__mock/ct?vmid=312&cmode=shell')
    const shot = async ([name, url, ready, act], suffix = '') => {
      await page.goto(url)
      await expect(page.getByTestId(ready).first()).toBeVisible()
      await expect(page.locator('main').getByText('Loading…')).toHaveCount(0)
      if (!url.includes('/313')) await expect(page.locator('.recharts-surface').first()).toBeVisible() // wiki1 is stopped: no charts
      await act?.(page)
      if (name === 'console') await expect(page.locator('canvas')).toBeVisible()
      if (name !== 'menu') await page.mouse.move(0, 0)
      if (suffix) await page.getByTestId(ready).scrollIntoViewIfNeeded()
      await page.waitForTimeout(400)
      await page.screenshot({ path: `docs/screenshots/lxc01-${name}${suffix}-${scheme}.png` })
    }
    for (const d of DIALOGS) await shot(d)
    await page.setViewportSize({ width: 390, height: 844 })
    await shot(DIALOGS[1], '-narrow')
  })
}

/** Power: the API asks because HA moves a container (its rule keeps assets1 with the stopped wiki1). */
for (const scheme of ['light', 'dark']) {
  test(`power question ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.request.get('/__mock/session?role=admin')
    for (const [path, data] of [['resources', { sid: 'ct:313', state: 'stopped' }], ['rules', { rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: ['ct:311', 'ct:313'] }]]) {
      expect((await page.request.post(`/api/v1/clusters/acme-lab/cluster/ha/${path}`, { headers: { 'X-Overvisor-Intent': '1' }, data })).status()).toBe(200)
    }
    await page.goto('/guests/313')
    await page.getByTestId('power-main').click()
    await page.getByTestId('inline-confirm-submit').click()
    await expect(page.getByTestId('ha-restart-note')).toBeVisible()
    await page.mouse.move(0, 0)
    await page.waitForTimeout(400)
    await page.screenshot({ path: `docs/screenshots/lxc01-power-restart-${scheme}.png` })
  })
}

/** While a task holds the container: its lock and dashes with the line that names the task, and the snapshots that cannot be read. */
for (const scheme of ['light', 'dark']) {
  test(`container during a task ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.request.get('/__mock/session?role=admin')
    await page.request.get('/__mock/ct?vmid=312&held=status,snapshots&lock=rollback&task=vzrollback&ago=60')
    for (const [name, url, ready] of [['held', '/guests/312', 'live-unanswered'], ['held-snapshots', '/guests/312/snapshots', 'snapshots-unanswered']]) {
      await page.goto(url)
      await expect(page.getByTestId(ready)).toBeVisible()
      await expect(page.locator('main').getByText('Loading…')).toHaveCount(0)
      if (name === 'held') await expect(page.locator('.recharts-surface').first()).toBeVisible()
      await page.mouse.move(0, 0)
      await page.waitForTimeout(400)
      await page.screenshot({ path: `docs/screenshots/lxc01-${name}-${scheme}.png` })
    }
  })
}
