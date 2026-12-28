// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 1, second independent review: the page. A number is that of a finding; all are repaired, so none has
// the mark of an expected failure (test.fail) any more.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const row = (page, node, iface) => page.locator(`[data-testid=net-iface][data-node="${node}"][data-iface="${iface}"]`)
const cell = (r, name) => r.locator(`[data-cell="${name}"]`)
const panel = (page) => page.getByTestId('net-panel')

test.use({ viewport: { width: 1440, height: 1000 } })

test.describe('the pve build', () => {
  test.use({ baseURL: LIVE })
  /** A recorded case; `change` alters the answer of the API on its way to the page. */
  const start = async (page, name, change) => {
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/__mock/clusters?set=two')
    await page.goto(`/__mock/network?case=${encodeURIComponent(name)}`)
    await expect(page.locator('body')).toContainText(name)
    if (change) await page.route(/\/api\/v1\/clusters\/lab2\/network$/, async (route) => {
      const response = await route.fetch()
      const json = await response.json()
      change(json.data.nodes.find((n) => n.node === 'lab-a').interfaces)
      await route.fulfill({ response, json })
    })
    await page.goto('/c/lab2/network/nodes')
    await expect(page.getByTestId('net-table')).toBeVisible()
  }

  test('finding 3: a staged type stands with the staged part, and the running one first', async ({ page }) => {
    await start(page, 'staged: another address', (all) => {
      const i = all.find((x) => x.iface === 'vmbr0')
      i.type = 'OVSBridge'
      i.running.type = 'bridge'  // what the API has to say after the fix
    })
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Address').locator('[data-side=staged]')).toBeVisible()
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Type')).toContainText(/^Bridge\s*staged: OVS bridge/, { timeout: 2000 })
  })

  test('finding 5: the address of an interface with DHCP is not known, which is not "none"', async ({ page }) => {
    await start(page, 'an address from DHCP')
    const eno2 = row(page, 'lab-a', 'eno2')
    await expect(cell(eno2, 'Carries')).toHaveText('Unknown')
    await eno2.getByTestId('net-open').click()
    await expect(panel(page).locator('[data-field=addresses]')).toBeVisible()
    await expect(panel(page).locator('[data-field=addresses]')).not.toHaveText('none', { timeout: 2000 })
  })

  test('finding 6: a filter for guests keeps a card whose guests cannot be told', async ({ page }) => {
    await start(page, 'failed: zones', (all) => all.push({ ...all.find((x) => x.iface === 'eno1'), iface: 'eno3', on: [],
      carries: [{ what: 'unknown', detail: 'SDN: the list of zones could not be read (not permitted)', how: 'not_read', via: [], after: false }] }))
    await expect(row(page, 'lab-a', 'eno3')).toBeVisible()
    await page.getByLabel('Carries').selectOption('guests')
    await expect(row(page, 'lab-a', 'vmbr0')).toBeVisible()
    await expect(row(page, 'lab-a', 'eno3')).toBeVisible({ timeout: 2000 })
  })
})

test('finding 7: "Unknown" says what it is about', async ({ page }) => {
  await page.goto('/c/acme-lab/network/nodes')
  const chip = cell(row(page, 'node1', 'eno1'), 'Carries').getByTestId('net-unknown')
  await expect(chip).toBeVisible()
  await expect(chip).toHaveText('Unknown: storage', { timeout: 2000 })
})
