// SPDX-License-Identifier: AGPL-3.0-or-later
// BAL-01 re-review. The FINDING test (N1) was renamed once the fix made it pass.
import { expect, rowMenuItem, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const haWrites = async (page) => (await writes(page)).filter((x) => x.path.startsWith('/cluster/ha/resources/'))

// Evidence for F1 (UI side; the API's 409 is tested in api/tests/test_bal01_rereview.py): the dialog sends the digest it
// read when it opened, shows the API's 409 with "Load the current values", and after reloading sends the new digest.
test('re-review F1: the digest read at opening is sent; a 409 is shown; reload picks up the new digest', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  const row = page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]')
  await (await rowMenuItem(page, row, 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await expect(dlg.getByTestId('ha-auto-rebalance-input')).toBeVisible()
  const before = (await haWrites(page)).length
  // from now on the HA config has a new digest (a change made elsewhere), and the API refuses the old one
  await page.route((u) => new URL(u).pathname.endsWith('/cluster/ha/resources'), async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    // The save at the end makes the page re-read this list; the test can end while that read is in this handler,
    // and the closed page then fails route.fetch / .json() ("Response has been disposed"). That is a race in the
    // test, not in the dialog: give up quietly. (Mid-test it would serve the old digest, which the assertions catch.)
    try {
      const r = await route.fetch()
      const j = await r.json()
      for (const x of j.data ?? []) x.digest = 'e'.repeat(40)
      return await route.fulfill({ response: r, json: j })
    } catch {
      return route.continue().catch(() => {})
    }
  })
  const bodies = []
  await page.route((u) => /\/cluster\/ha\/resources\/vm(:|%3A)214$/.test(new URL(u).pathname), (route) => {
    const b = route.request().postDataJSON()
    bodies.push(b)
    if (b.digest !== 'e'.repeat(40)) {
      return route.fulfill({ status: 409, json: { error: 'changed', detail: 'The HA settings of vm:214 changed since you opened them (in Overvisor or Proxmox). Nothing was saved: look at the current values and try again.' } })
    }
    return route.continue()
  })
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg.getByRole('alert')).toContainText('changed since you opened them')
  expect(bodies).toEqual([{ auto_rebalance: false, digest: 'f'.repeat(40) }])
  expect((await haWrites(page)).length).toBe(before)
  await dlg.getByTestId('ha-reload').click()
  await expect(dlg.getByTestId('ha-auto-rebalance-input')).toBeChecked()
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dlg).toHaveCount(0)
  expect(bodies.at(-1)).toEqual({ auto_rebalance: false, digest: 'e'.repeat(40) })
})

// Regression for re-review N1 (fixed). The bug: when the dialog could not read the HA config (GET /cluster/ha/resources fails, or its items carry no digest), it
// falls back to the page's copy and sends the change WITHOUT a digest: the API then skips its check and Proxmox gets
// no digest, so the compare-and-set that F1 added is silently off. On the live (pve) build a change should not be
// sent unguarded: refuse or retry the read, or say so.
test('re-review N1: the HA dialog does not write without a digest when the HA config could not be read', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/ha')
  const row = page.locator('[data-testid=ha-resource-row][data-sid="vm:214"]')
  await expect(row).toBeVisible()
  await page.route((u) => new URL(u).pathname.endsWith('/cluster/ha/resources'), (route) =>
    route.request().method() === 'GET' ? route.fulfill({ status: 503, json: { error: 'upstream', detail: 'Proxmox did not answer' } }) : route.continue())
  await (await rowMenuItem(page, row, 'ha-row-menu', 'ha-row-change')).click()
  const dlg = page.getByTestId('ha-resource-dialog')
  await expect(dlg.getByTestId('ha-auto-rebalance-input')).toBeVisible()
  await dlg.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await page.waitForTimeout(1500)
  const w = await haWrites(page)
  expect(w.filter((x) => !('digest' in (x.body ?? {})))).toEqual([])
})
