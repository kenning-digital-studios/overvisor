// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 1: the tests of a second independent review. A test whose name starts with a finding's
// number shows that finding. `test.fail()` is strict: once the finding is settled the test turns red, and the line has to go.
import { readFileSync } from 'node:fs'
import { expect, test } from './helpers'
import { healthy } from '../src/lib/fwhealthy.test-util.js'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const load = () => JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8'))
const BASE = '/api/v1/clusters/acme-lab'
const guestsRow = (page) => page.locator('[data-testid=fw-level][data-level=guests]')

test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

/** The pve build; `answers` can be changed while the page is open. A number is an HTTP error. */
async function serve(page, answers) {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/__mock/clusters?set=two')
  const give = (key) => (r) => (typeof answers[key] === 'number' ? r.fulfill({ status: answers[key], json: { error: 'cluster_unreachable' } })
    : r.fulfill({ json: { data: answers[key], fetched_at: Date.now() / 1000, stale: false } }))
  await page.route((u) => u.pathname === `${BASE}/firewall`, give('firewall'))
  await page.route((u) => u.pathname === `${BASE}/firewall/guests`, give('guests'))
}

test('N1: Levels does not go on saying in green what the guests did before their list could not be read any more', async ({ page }) => {
  await page.clock.install()
  const { firewall, guests } = healthy(load())  // it starts green: no node with a fault in its files
  const answers = { firewall, guests }
  await serve(page, answers)
  await page.goto('/c/acme-lab/network')
  await expect(guestsRow(page).getByTestId('fw-chip')).toHaveText('6 of 27 filtering')
  answers.guests = 503  // the list of guests can no longer be read; the rest of the page can
  await page.clock.runFor(130_000)
  await expect(page.getByTestId('fw-guest-list').getByTestId('fw-refresh-failed')).toBeVisible()  // said far below, at the list
  const chip = guestsRow(page).getByTestId('fw-chip')
  const said = await guestsRow(page).innerText()
  expect(await chip.getAttribute('data-tone') !== 'good' || /older|refresh|state of/i.test(said), `Levels says: ${said}`).toBe(true)
})

test('N2: the table Nodes does not count a rule as off when nobody can tell whether it is on', async ({ page }) => {
  const lab = load()
  const node1 = lab.firewall.nodes.find((n) => n.node === 'node1')
  Object.assign(node1.rules[0], { enable: null, active: false, why: ['unknown'] })
  await serve(page, lab)
  await page.goto('/c/acme-lab/network')
  await expect(page.locator('[data-testid=fw-level][data-level="node/node1"]')).toContainText('not known of 1 whether it is on')
  await expect(page.locator('[data-testid=fw-node][data-node=node1]').getByRole('cell').last()).not.toHaveText('0 / 1')
})
