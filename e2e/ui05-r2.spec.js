// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review 2 fixes. Mock API; responses rewritten in
// the browser. R3: an RRD answer that is not a list shows the charts' own error and the rest of the page.
// R4: a failed detail request: Subscription and repositories says "Not available." like every other section.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const go = async (page) => {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
}
const perf = (page) => page.locator('section[aria-labelledby="node-perf"]')

for (const [tag, data] of [['an object', { a: 1 }], ['a number', 5], ['a string', 'abc']]) {
  test(`R3: an RRD answer that is ${tag}: the charts say "Could not load data: Unreadable", the page stays`, async ({ page }) => {
    await page.route('**/nodes/node1/rrd*', (route) => route.fulfill({ status: 200, json: { data } }))
    await go(page)
    await expect(perf(page).getByRole('alert')).toHaveText('Could not load data: Unreadable')
    await expect(perf(page).locator('svg.recharts-surface')).toHaveCount(0)
    await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE')
    await expect(page.getByTestId('node-network').locator('table')).toHaveCount(1)
  })
}

test('R3: a normal RRD answer still draws the charts, no error', async ({ page }) => {
  await go(page)
  await expect(perf(page).getByRole('alert')).toHaveCount(0)
  await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE')
  await expect(perf(page).locator('svg.recharts-surface').first()).toBeVisible()
})

test('R4: a failed detail request: Subscription and repositories says exactly "Not available.", no table, no spinner', async ({ page }) => {
  await page.route('**/nodes/node1/detail', (route) => route.fulfill({ status: 502, json: { error: 'pve_unreachable', message: 'x' } }))
  await go(page)
  const s = page.getByTestId('node-subscription')
  await expect(s.getByTestId('not-available')).toHaveText('Not available.')
  await expect(s.getByTestId('not-available')).toHaveCount(1)
  await expect(s.locator('table, dl, [role="status"]')).toHaveCount(0)
})

test('R4: while the detail loads, Subscription and repositories shows Loading, not "Not available"', async ({ page }) => {
  let release
  const gate = new Promise((r) => { release = r })
  await page.route('**/nodes/node1/detail', async (route) => { await gate; await route.continue() })
  await go(page)
  const s = page.getByTestId('node-subscription')
  await expect(s.getByRole('status')).toHaveText('Loading…')
  await expect(s.getByTestId('not-available')).toHaveCount(0)
  release()
  await expect(s.getByTestId('repo-row').first()).toBeVisible()
  await expect(s.getByTestId('not-available')).toHaveCount(0)
})
