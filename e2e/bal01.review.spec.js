// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01: regression test for its review.
import { expect, rowMenuItem, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()

// Regression for review F1 (fixed). The bug: turning "May be moved by automatic rebalancing" off also re-sends state, max_restart, max_relocate and failback
// from the page's (possibly stale) copy, without the resource's digest (GET /cluster/ha/resources returns one). If
// someone set the resource to stopped meanwhile, this checkbox puts it back to started; an unset max_restart becomes
// an explicit one. The per-guest switch should send auto_rebalance (and the digest) only.
test('review F1: the HA dialog sends only auto_rebalance (plus the digest) when only that checkbox changed', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  await (await rowMenuItem(page, page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]'), 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg).toHaveCount(0)
  const w = (await writes(page)).filter((x) => x.path.startsWith('/cluster/ha/resources/')).at(-1)
  expect(Object.keys(w.body).filter((k) => k !== 'digest').sort()).toEqual(['auto_rebalance'])
  expect(w.body.digest).toMatch(/^[0-9a-f]+$/)
})
