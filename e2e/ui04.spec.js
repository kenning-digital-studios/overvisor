// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-04: the node page's "Virtual machines" table (was "High availability"), against the mock API with node1:
// web1, files1, cache1, queue1, kube2 HA; render1, license1 not HA; template 903; its containers ci1, media1, wiki1 (stopped) and template 314.
// Facts only: no predicted target, no prediction line, no tooltips, no explanatory text.
import { expect, menuItem, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const node1 = async (page) => {
  await page.goto('/__mock/session?role=admin&task_ms=1200')
  await page.request.get('/__mock/template903?node=node1')
  await page.goto('/nodes/node1')
  const sec = page.getByTestId('node-ha')
  await expect(sec.getByTestId('guest-row')).toHaveCount(12)
  return sec
}
const cell = (sec, vmid, c) => sec.locator(`tr[data-vmid="${vmid}"] [data-cell="${c}"]`)
const names = (sec) => sec.getByTestId('guest-row').locator('td:first-child a').allInnerTexts()

test('node1: every guest in one table, name order, template last; HA facts per row; nothing predicted', async ({ page }) => {
  const sec = await node1(page)
  await expect(sec.getByRole('heading', { level: 2 })).toHaveText('Virtual machines and containers')
  await expect(sec.getByRole('link', { name: 'HA page' })).toBeVisible()
  expect(await names(sec)).toEqual(['cache1', 'ci1', 'files1', 'kube2', 'license1', 'media1', 'queue1', 'render1', 'web1', 'wiki1', 'debian-13-ct', 'win11-template'])
  await expect(sec.locator('thead th')).toHaveText(['Name', 'VMID', 'Power state', 'CPU', 'Memory', 'Uptime', 'HA', 'Tier', 'Node rule', 'Affinity', 'On maintenance'])
  // the name is a cluster-scoped link to the VM page
  await expect(sec.locator('tr[data-vmid="251"] a')).toHaveAttribute('href', /\/c\/acme-lab\/guests\/251$/)
  // not HA-managed: the chip, and nothing else in the HA columns
  for (const v of [290, 291]) {
    await expect(cell(sec, v, 'ha')).toHaveText('Not HA-managed')
    await expect(cell(sec, v, 'tier')).toHaveText('—')
    await expect(cell(sec, v, 'rule')).toHaveText('—')
    await expect(cell(sec, v, 'maint')).toHaveText('stays running, stops if the node goes down')
  }
  // HA guests: state, tier 1 untagged, the all-node rule restricts nothing, affinity partners, the allowed nodes
  await expect(cell(sec, 251, 'ha')).toHaveText('started')
  await expect(cell(sec, 251, 'tier')).toHaveText('1 untagged')
  await expect(cell(sec, 251, 'rule')).toHaveText('san-nodes · any node')
  await expect(cell(sec, 251, 'affinity')).toHaveText('apart from web2 · web-apart')
  await expect(cell(sec, 251, 'maint')).toHaveText('moves to node2, node3 or node4')  // web2 runs on node5
  await expect(cell(sec, 224, 'affinity')).toHaveText('apart from db1 · db-files-apart')
  await expect(cell(sec, 224, 'maint')).toHaveText('moves to node2, node4 or node5')  // db1 runs on node3
  await expect(cell(sec, 265, 'maint')).toHaveText('moves to node2, node3 or node5')  // queue2 runs on node4
  await expect(cell(sec, 261, 'maint')).toHaveText('moves to node2, node3, node4 or node5')
  await expect(cell(sec, 261, 'status')).toHaveText('Running')
  // the template: last, with its chip, no HA facts
  const t = sec.locator('tr[data-vmid="903"]')
  await expect(t.getByTestId('chip-template')).toHaveText('Template')
  await expect(cell(sec, 903, 'maint')).toHaveText('—')
  // gone: the move list, the amber sentence, the prediction line, the chip row, "strict node-affinity"
  await expect(sec).not.toContainText('prediction')
  await expect(sec).not.toContainText('strict node-affinity')
  await expect(sec).not.toContainText('HA moves')
  await expect(sec).not.toContainText('Not HA-managed, still running')
  await expect(sec).not.toContainText('vm:224 started')
  // no tooltips on hover
  await sec.locator('tr[data-vmid="251"] [data-cell="rule"]').hover()
  await sec.locator('thead th[data-col="maint"] button').hover()
  await page.waitForTimeout(400)
  await expect(page.getByRole('tooltip')).toHaveCount(0)
})

test('sorting: a header click sorts by that column, again reverses; templates stay last', async ({ page }) => {
  const sec = await node1(page)
  await expect(sec.locator('th[data-col="name"]')).toHaveAttribute('aria-sort', 'ascending')
  await sec.locator('th[data-col="vmid"] button').click()
  await expect(sec.locator('th[data-col="vmid"]')).toHaveAttribute('aria-sort', 'ascending')
  expect(await sec.getByTestId('guest-row').evaluateAll((rs) => rs.map((r) => Number(r.dataset.vmid)))).toEqual([224, 251, 261, 265, 272, 290, 291, 312, 313, 315, 314, 903])
  await sec.locator('th[data-col="vmid"] button').click()
  expect(await sec.getByTestId('guest-row').evaluateAll((rs) => rs.map((r) => Number(r.dataset.vmid)))).toEqual([315, 313, 312, 291, 290, 272, 265, 261, 251, 224, 903, 314])
  await sec.locator('th[data-col="ha"] button').click()
  expect((await names(sec)).slice(-7)).toEqual(['ci1', 'license1', 'media1', 'render1', 'wiki1', 'debian-13-ct', 'win11-template'])
})

test('maintenance dialog: the facts in one line; power dialog: not HA-managed and running here', async ({ page }) => {
  await node1(page)
  await (await menuItem(page, 'node', 'maintenance-toggle')).click()
  const dlg = page.getByTestId('maintenance-dialog')
  await expect(dlg.getByTestId('maintenance-plan')).toHaveText('5 HA guests move (to node2, node3, node4 or node5); not HA-managed, stay running: ci1, license1, media1, render1')
  await expect(dlg).not.toContainText('prediction')
  await page.getByRole('button', { name: 'Cancel' }).click()
  await (await menuItem(page, 'node', 'node-reboot')).click()
  await expect(page.getByTestId('power-not-ha')).toHaveText('Not HA-managed and running here: ci1, license1, media1, render1.')
  await expect(page.getByTestId('node-power-dialog')).not.toContainText('prediction')
})

test('a migration in progress shows the HA manager\'s real target; the guest leaves the table when it has moved', async ({ page }) => {
  const sec = await node1(page)
  await page.request.get('/__mock/ha-moving?vmid=261&target=node4')
  await expect(cell(sec, 261, 'maint')).toHaveText('migrating → node4', { timeout: 8_000 })
  await expect(cell(sec, 261, 'ha')).toHaveText('migrate')
  await page.request.get('/__mock/ha-moving?vmid=261&target=node4&done=1')
  await expect(sec.locator('tr[data-vmid="261"]')).toHaveCount(0, { timeout: 8_000 })
  await expect(sec.getByTestId('guest-row')).toHaveCount(11)
})

test('narrow screen: the table scrolls inside its own region, the page does not', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const sec = await node1(page)
  const region = sec.locator('[data-scroll-region="x"]')
  expect(await region.evaluate((el) => el.scrollWidth > el.clientWidth)).toBe(true)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})

test('review F1: HA disarmed: rows and the maintenance dialog say the HA guests stay; Proxmox ignores the request', async ({ page }) => {
  const sec = await node1(page)
  // the HA page's Disarm (confirmed with the cluster's name), as a user would
  await page.goto('/ha')
  await page.getByTestId('ha-disarm').click()
  await page.getByTestId('confirm-input').fill('acme-lab')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'HA disarmed' })).toBeVisible()
  await page.goto('/nodes/node1')
  await expect(cell(sec, 251, 'maint')).toHaveText('stays: HA disarmed, maintenance ignored')
  await expect(cell(sec, 251, 'ha')).toHaveText(/^freeze\s*requested started$/)  // resource mode freeze; the request is unchanged
  await expect(cell(sec, 290, 'maint')).toHaveText('stays running, stops if the node goes down')
  await (await menuItem(page, 'node', 'maintenance-toggle')).click()
  await expect(page.getByTestId('maintenance-dialog').getByTestId('maintenance-plan')).toHaveText(
    'HA is disarmed: Proxmox ignores maintenance requests; HA guests stay: cache1, files1, kube2, queue1, web1; not HA-managed, stay running: ci1, license1, media1, render1')
})
