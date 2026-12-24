// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review fixes (R1): every node-page section shows an error the API reports as "Not available (<error>)",
// never as empty data or with the wrong reason. The detail response is rewritten in the browser, as in
// e2e/ui05-rereview.spec.js.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const open = async (page, parts) => {
  await page.route('**/nodes/node1/detail', async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    Object.assign(body.data, parts)
    await route.fulfill({ response: res, json: body })
  })
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
  await expect(page.getByTestId('node-summary')).toContainText('Proxmox VE')
}

test('disks: Proxmox refused (403): the permission reason', async ({ page }) => {
  await open(page, { disks: { error: 'PveForbidden' } })
  await expect(page.getByTestId('node-disks')).toHaveText(/Not available \(PveForbidden; SMART needs Sys\.Audit on \/\)\./)
  await expect(page.getByTestId('node-disks').locator('table')).toHaveCount(0)
})

for (const err of ['PveUnauthorized', 'PveUnreachable', 'PveHttpError']) {
  test(`disks: ${err} is not blamed on a permission`, async ({ page }) => {
    await open(page, { disks: { error: err } })
    await expect(page.getByTestId('node-disks')).toContainText(`Not available (${err}).`)
    await expect(page.getByTestId('node-disks')).not.toContainText('Sys.Audit')
  })
}

test('network: an error, never an empty interfaces table', async ({ page }) => {
  await open(page, { network: { error: 'PveUnreachable' } })
  const sec = page.getByTestId('node-network')
  await expect(sec).toContainText('Not available (PveUnreachable).')
  await expect(sec.locator('table')).toHaveCount(0)
})

test('subscription: an error says so (the rows used to vanish)', async ({ page }) => {
  await open(page, { subscription: { error: 'PveHttpError' } })
  const sec = page.getByTestId('node-subscription')
  await expect(sec).toContainText('Subscription not available (PveHttpError).')
  await expect(sec.getByTestId('repo-row')).toHaveCount(7)
})

test('every part unreadable at once: each section says so; the rest of the page stays', async ({ page }) => {
  const e = { error: 'Unreadable' }
  await open(page, { disks: e, network: e, updates: e, subscription: e, repositories: e })
  await expect(page.getByTestId('not-available')).toHaveCount(5)
  await expect(page.getByTestId('node-disks')).not.toContainText('Sys.Audit')
  await expect(page.getByTestId('node-ha').getByTestId('guest-row').first()).toBeVisible()
})

test('performance: a failed first chart read is an error, not empty charts', async ({ page }) => {
  await page.route('**/nodes/node1/rrd**', (route) => route.fulfill({ status: 502, json: { error: 'upstream', detail: 'Proxmox unreachable' } }))
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
  await expect(page.locator('section[aria-labelledby="node-perf"]').getByRole('alert')).toContainText('Could not load data')
})

test('the example data still shows every section as before', async ({ page }) => {
  await open(page, {})
  await expect(page.getByTestId('disk-row').first()).toBeVisible()
  await expect(page.getByTestId('node-network').locator('tbody tr')).toHaveCount(2)
  await expect(page.getByTestId('not-available')).toHaveCount(0)
})
