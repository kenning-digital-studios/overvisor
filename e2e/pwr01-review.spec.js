// SPDX-License-Identifier: AGPL-3.0-or-later
// PWR-01 review: what the power dialog of an only node says, and what it says when the plan does not say so. All pass.
import { expect, menuItem, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const OLD = 'Turn on maintenance mode first so HA moves its guests away; the API refuses while started HA guests run here.'
const PLAN = /\/nodes\/node1\/maintenance$/

/** The session of node1 alone; `change` edits the API's plan on its way to the page. */
async function open(page, change, item = 'node-reboot') {
  await page.goto('/__mock/session?role=admin&task_ms=1200')
  await page.goto('/__mock/one-node')
  await page.route(PLAN, async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    const r = await route.fetch()
    const body = await r.json()
    const status = change?.(body.data)
    return status ? route.fulfill({ status, json: { error: 'unavailable', detail: 'not now' } }) : route.fulfill({ response: r, json: body })
  })
  await page.goto('/nodes/node1')
  await (await menuItem(page, 'node', item)).click()
  return page.getByTestId('node-power-dialog')
}

test('PWR-01 review: a container and a VM without a name are named, a template and a stopped guest are not', async ({ page }) => {
  const dlg = await open(page, (d) => {
    const g = d.guests[0]
    const row = (x) => ({ ...g, ha: null, template: false, status: 'running', ...x })
    d.guests = [row({ vmid: 301, sid: 'ct:301', type: 'lxc', name: 'proxy1' }), row({ vmid: 302, sid: 'vm:302', name: null }),
      row({ vmid: 303, sid: 'vm:303', name: 'golden1', template: true }), row({ vmid: 304, sid: 'vm:304', name: 'spare1', status: 'stopped' })]
  }, 'node-shutdown')
  await expect(dlg.getByTestId('power-running')).toHaveText('Running here: proxy1, 302.')
})

test('PWR-01 review: no running guest, no line; maintenance mode on, still no maintenance sentence', async ({ page }) => {
  const dlg = await open(page, (d) => {
    d.maintenance = true
    d.guests.forEach((g) => { g.status = 'stopped' })
  })
  await expect(dlg.getByTestId('power-only-node')).toBeVisible()
  await expect(dlg.getByTestId('power-running')).toHaveCount(0)
  await expect(dlg).not.toContainText(/maintenance mode/i)
})

test('PWR-01 review: only_node false, not there or not a boolean: the old text', async ({ page }) => {
  for (const v of [false, undefined, 'false', 1]) {
    await page.unroute(PLAN)
    const dlg = await open(page, (d) => { d.only_node = v })
    await expect(dlg).toContainText(OLD)
    await expect(dlg.getByTestId('power-not-ha')).toContainText('Not HA-managed and running here:')
    await expect(dlg.getByTestId('power-only-node')).toHaveCount(0)
    await expect(dlg.getByTestId('power-running')).toHaveCount(0)
  }
})

test('PWR-01 review: the plan could not be read: the old text', async ({ page }) => {
  const dlg = await open(page, () => 503)
  await expect(dlg).toContainText(OLD)
  await expect(dlg.getByTestId('power-only-node')).toHaveCount(0)
})

test('PWR-01 review: a refusal does not bring the anyway box on an only node', async ({ page }) => {
  const dlg = await open(page)
  await page.route(/\/nodes\/node1\/power$/, (route) => route.fulfill({ status: 409, json: { error: 'ha_guests_running', detail: 'Started HA guests run on node1: vm:251', sids: ['vm:251'] } }))
  await page.getByTestId('confirm-input').fill('node1')
  await page.getByTestId('confirm-submit').click()
  await expect(dlg.getByTestId('confirm-error')).toBeVisible()
  await expect(page.getByTestId('node-ignore-ha')).toHaveCount(0)
})
