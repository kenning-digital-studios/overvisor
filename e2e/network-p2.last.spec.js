// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2, the tests of a last independent look at the page. The second one showed a fault (number 2) until it was repaired; the first says what was tried, and holds.
import { expect, test as base } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const test = base.extend({ baseURL: async ({}, use) => use(LIVE), viewport: { width: 1440, height: 1000 } }) // eslint-disable-line no-empty-pattern

const hook = async (page, q) => { const r = await page.request.get(`${LIVE}/__mock/network02?${q}`); expect(r.ok()).toBe(true); return r.json() }
const state = (page) => page.getByTestId('net-confirm-state')
async function apply(page) {
  await page.locator('[data-testid=net-node][data-node="node4"]').getByTestId('net-node-menu').click()
  await page.getByTestId('net-do-staged').click()
  await page.getByTestId('net-apply').click()
  await page.getByTestId('net-confirm').fill('node4')
  await page.getByTestId('net-submit').click()
}

for (const known of [true, false]) {
  test(`the answer of an apply is lost, and somebody else had applied before it, which this page ${known ? 'knows' : 'has not heard of yet'}: it does not say "Applied"`, async ({ page, context }) => {
    await page.request.get(`${LIVE}/__mock/session?role=admin`)
    await hook(page, 'on=1&time=200&elsewhere=node4')
    let sent = false
    if (!known) {
      page.on('request', (r) => { if (r.method() === 'POST' && r.url().endsWith('/network/node4/apply')) sent = true })
      // up to its own apply the page has only the answer from before the other one
      await page.route('**/network/watch', async (r) => { const response = await r.fetch(); await r.fulfill(sent ? { response } : { response, json: { watch: null } }) })
      await page.goto('/c/acme-lab/network/nodes?node=node4')
      await expect(page.getByTestId('net-table')).toBeVisible()
    }
    const two = await context.newPage()
    await two.goto('/c/acme-lab/network/nodes?node=node4')
    await apply(two)
    await expect(state(two)).toContainText('Applied: node4')
    await two.close()
    await hook(page, 'elsewhere=node4&apply=lost-before')
    if (known) await page.goto('/c/acme-lab/network/nodes?node=node4')
    await apply(page)
    await expect(page.getByTestId('net-apply-dialog')).toHaveAttribute('data-sent', 'unknown')
    await page.waitForTimeout(3000) // the watch is asked again in that time
    expect((await hook(page, '')).writes.filter((w) => w.route === 'POST apply')).toHaveLength(2)
    await expect(state(page)).toContainText('Sent, not known: node4', { timeout: 1000 })
  })
}
