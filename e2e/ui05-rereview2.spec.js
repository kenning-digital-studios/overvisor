// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review 2. Mock API; responses rewritten in the browser.
// Regression R3 and R4:
//  R3 (pre-existing): an RRD answer that is not a list (data {} or 5) blanks the whole page: Node.jsx maps it as a list.
//  R4: when the node detail request fails, every section says "Not available." except Subscription and repositories,
//      which is left empty under its heading.
// The other tests pin the R1 fix: every section shows the part's error by its name; only Disks, only for PveForbidden,
// adds the permission reason; no tooltips.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const SECTIONS = ['node-summary', 'node-disks', 'node-updates', 'node-subscription', 'node-network']
const withParts = async (page, parts) => {
  await page.route('**/nodes/node1/detail', async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    Object.assign(body.data, parts)
    await route.fulfill({ response: res, json: body })
  })
}
const go = async (page) => {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
}

for (const err of ['PveForbidden', 'PveUnauthorized', 'PveUnreachable', 'PveHttpError', 'Unreadable']) {
  test(`every detail section shows ${err} as itself, never as data; the permission reason only on Disks for PveForbidden`, async ({ page }) => {
    const e = { error: err }
    await withParts(page, { status: e, disks: e, updates: e, subscription: e, repositories: e, network: e })
    await go(page)
    await expect(page.getByTestId('node-summary')).toContainText(`Not available (${err}).`)
    await expect(page.getByTestId('node-disks')).toContainText(err === 'PveForbidden' ? `Not available (${err}; SMART needs Sys.Audit on /).` : `Not available (${err}).`)
    await expect(page.getByTestId('node-updates')).toContainText(`Not available (${err}).`)
    await expect(page.getByTestId('node-subscription')).toContainText(`Subscription not available (${err}).`)
    await expect(page.getByTestId('node-subscription')).toContainText(`Repositories not available (${err}).`)
    await expect(page.getByTestId('node-network')).toContainText(`Not available (${err}).`)
    for (const id of SECTIONS) {
      const s = page.getByTestId(id)
      await expect(s.locator('table, dl')).toHaveCount(0)
      if (id !== 'node-disks') await expect(s).not.toContainText('Sys.Audit')
      expect(await s.locator('[title], [role="tooltip"]').count()).toBe(0)
    }
  })
}

test('the charts: an RRD request that fails shows its error, not empty charts', async ({ page }) => {
  await page.route('**/nodes/node1/rrd*', (route) => route.fulfill({ status: 502, json: { error: 'pve_unreachable', message: 'x' } }))
  await go(page)
  await expect(page.locator('section[aria-labelledby="node-perf"]')).toContainText('The API answered 502')
})

for (const [tag, data] of [['an object', { a: 1 }], ['a number', 5]]) {
  test(`regression R3: an RRD answer that is ${tag} costs the charts, not the whole page`, async ({ page }) => {
    await page.route('**/nodes/node1/rrd*', (route) => route.fulfill({ status: 200, json: { data } }))
    await go(page)
    await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE', { timeout: 5000 })
    await expect(page.getByTestId('node-disks')).toBeVisible()
  })
}

test('a failed node detail request: Summary, Disks, Updates and Network say "Not available", none is an empty table or a spinner', async ({ page }) => {
  await page.route('**/nodes/node1/detail', (route) => route.fulfill({ status: 502, json: { error: 'pve_unreachable', message: 'x' } }))
  await go(page)
  for (const id of ['node-summary', 'node-disks', 'node-updates', 'node-network']) {
    await expect(page.getByTestId(id)).toContainText('Not available.')
    await expect(page.getByTestId(id).locator('table, [role="status"]')).toHaveCount(0)
  }
})

test('regression R4: a failed node detail request: Subscription and repositories says "Not available", as every other section', async ({ page }) => {
  await page.route('**/nodes/node1/detail', (route) => route.fulfill({ status: 502, json: { error: 'pve_unreachable', message: 'x' } }))
  await go(page)
  await expect(page.getByTestId('node-network')).toContainText('Not available.')
  await expect(page.getByTestId('node-subscription')).toContainText('Not available')
})

test('Virtual machines: a failed maintenance plan shows its error, not a spinner', async ({ page }) => {
  await page.route('**/nodes/node1/maintenance', (route) => route.fulfill({ status: 502, json: { error: 'pve_unreachable', message: 'x' } }))
  await go(page)
  await expect(page.getByTestId('node-ha')).toContainText('The API answered 502')
})
