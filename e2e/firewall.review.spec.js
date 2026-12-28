// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 1, UI half: the tests of an independent review. Each test FAILS until the finding
// whose number starts its name is settled.
import { readFileSync } from 'node:fs'
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const load = () => JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8'))

/** The pve build with these answers, as in firewall.spec.js. */
async function serve(page, { firewall, guests, vms }) {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/__mock/clusters?set=two')
  const base = '/api/v1/clusters/acme-lab'
  const answer = (data) => (r) => r.fulfill({ json: { data, fetched_at: Date.now() / 1000 - 5, stale: false } })
  await page.route((u) => u.pathname === `${base}/firewall`, answer(firewall))
  await page.route((u) => u.pathname === `${base}/firewall/guests`, answer(guests))
  await page.route((u) => u.pathname === `${base}/vms/node1/251/firewall`, answer(vms[251]))
}

test.describe('the pve build', () => {
  test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

  test('R1: a rule nobody could judge is not said to "not filter there"', async ({ page }) => {
    // what fwstate.py answers when only the options of web1 could not be read: its reference is unknown, sent as active: false
    const lab = load()
    const errors = [{ scope: 'guest.options', node: 'node1', vmid: 251, error: 'timeout' }]
    lab.firewall.errors = errors
    lab.firewall.groups.find((g) => g.group === 'webservers').used_by[0].active = false
    lab.guests.errors = errors
    lab.guests.guests = lab.guests.guests.map((g) => (g.vmid === 251 ? { ...g, enabled: null, state: 'unknown' } : g))
    await serve(page, lab)
    await page.goto('/c/acme-lab/network')
    await expect(page.locator('[data-testid=fw-guest][data-vmid="251"]')).toContainText('Unknown')
    await expect(page.locator('[data-group=webservers]').getByTestId('fw-used-by')).toContainText('web1')
    await expect(page.locator('[data-group=webservers]').getByTestId('fw-used-by')).not.toContainText('does not filter there')
  })

  test('R5: an answer without data is not "Off"', async ({ page }) => {
    await serve(page, { ...load(), vms: { 251: null } })
    await page.goto('/c/acme-lab/guests/251/firewall')
    await expect(page.getByTestId('vm-firewall').or(page.getByTestId('fw-failed'))).toBeVisible()
    await expect(page.getByTestId('vm-tabs').locator('xpath=following-sibling::*').first()).not.toContainText('Off')
  })
})

test('R4: on a phone the status chip does not cover the value next to it', async ({ page }) => {
  for (const width of [320, 360]) {
    await page.setViewportSize({ width, height: 800 })
    await page.goto('/c/acme-lab/guests/224/firewall')
    await expect(page.getByTestId('fw-nics')).toBeVisible()
    const over = await page.getByTestId('fw-guest-status').evaluate((el) => {
      const text = document.createRange()
      text.selectNodeContents(el.querySelectorAll('dd')[1])
      return el.querySelector('[data-testid=fw-chip]').getBoundingClientRect().right - text.getBoundingClientRect().left
    })
    expect.soft(over, `${width}`).toBeLessThanOrEqual(0)
  }
})

test('R10: a group that does not exist has no rules on the Network page', async ({ page }) => {
  await page.goto('/c/acme-lab/guests/248/firewall')
  await expect(page.getByTestId('fw-guest-rules')).toContainText('there is no security group named monitoring-agents')
  await expect(page.getByTestId('fw-guest-rules')).not.toContainText('Their rules are on the Network page')
})
