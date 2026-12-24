// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review 3: passing pins for the RRD guard on falsy
// non-list answers (true, 0, ""): the charts' own error, the page stays. Mock API; RRD rewritten in the browser.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

for (const [tag, data] of [['true', true], ['0', 0], ['an empty string', '']]) {
  test(`an RRD answer that is ${tag}: "Could not load data: Unreadable" in the charts, the rest of the page stays`, async ({ page }) => {
    await page.route('**/nodes/node1/rrd*', (route) => route.fulfill({ status: 200, json: { data } }))
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/nodes/node1')
    const perf = page.locator('section[aria-labelledby="node-perf"]')
    await expect(perf.getByRole('alert')).toHaveText('Could not load data: Unreadable')
    await expect(perf.locator('svg.recharts-surface')).toHaveCount(0)
    await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE')
    await expect(page.getByTestId('node-subscription').getByTestId('repo-row').first()).toBeVisible()
  })
}
