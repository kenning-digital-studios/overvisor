// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, the tests of a last independent check: what the dialog says after a 500 of Proxmox, for every
// kind of change, and the words about the NICs.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await (await page.request.get('/__mock/writes')).json()).length
async function start(page, more = []) {
  await page.goto('/__mock/session?role=admin')
  for (const q of ['guard=ok&vmid=251&contract=1', ...more]) await hook(page, q)
  await page.goto('/c/acme-lab/guests/251/firewall')
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
}
const submit = (page) => page.getByTestId('fw-submit')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const closed = (page) => page.locator('[data-fact=closed]')
async function pick(page, menu, action) {
  await page.getByRole('button', { name: `${menu}: actions`, exact: true }).click()
  await page.getByTestId(`fw-do-${action}`).click()
}
const fill = (page, id, text) => page.getByTestId(id).fill(text)

const CHANGES = {
  options: async (p) => { await p.getByTestId('fw-edit-options').click(); await p.getByTestId('fw-opt-macfilter').selectOption('on') },
  rule_add: async (p) => { await p.getByTestId('fw-add-rule').click(); await fill(p, 'fw-f-comment', 'Once') },
  rule_edit: async (p) => { await pick(p, 'Rule 1', 'edit'); await fill(p, 'fw-f-comment', 'Once') },
  rule_move: (p) => pick(p, 'Rule 0', 'down'),
  rule_delete: (p) => pick(p, 'Rule 1', 'delete'),
  alias_add: async (p) => { await p.getByTestId('fw-add-alias').click(); await fill(p, 'fw-f-name', 'cache'); await fill(p, 'fw-f-cidr', '10.20.0.90') },
  alias_edit: async (p) => { await pick(p, 'Alias spare', 'edit'); await fill(p, 'fw-f-comment', 'Once') },
  alias_delete: async (p) => { await pick(p, 'Alias spare', 'delete'); await fill(p, 'fw-confirm', 'spare') },
  ipset_add: async (p) => { await p.getByTestId('fw-add-ipset').click(); await fill(p, 'fw-f-name', 'partners') },
  ipset_edit: async (p) => { await pick(p, 'IP set zspare', 'edit'); await fill(p, 'fw-f-comment', 'Once') },
  ipset_delete: async (p) => { await pick(p, 'IP set zspare', 'delete'); await fill(p, 'fw-confirm', 'zspare') },
  entry_add: async (p) => { await pick(p, 'IP set members', 'add-entry'); await fill(p, 'fw-f-cidr-text', '10.20.3.0/24') },
  entry_edit: async (p) => { await pick(p, 'Entry 10.20.1.0/24 of members', 'edit'); await fill(p, 'fw-f-comment', 'Once') },
  entry_delete: (p) => pick(p, 'Entry 10.20.1.0/24 of members', 'delete'),
}

for (const [op, open] of Object.entries(CHANGES)) {
  test(`${op}: a 500 after which it is not known what was saved, and one that saved nothing`, async ({ page }) => {
    for (const [fail, found] of [['saved-500', 'is not what it was before'], ['refuse-unread', 'could not be read again'], ['refuse', null]]) {
      await start(page, ['vmid=251&elsewhere=insert', 'fail=none'])
      const before = await writes(page)
      await open(page)
      await expect(page.getByTestId('fw-dialog')).toHaveAttribute('data-op', op === 'rule_move' ? /rule_move/ : /./)
      await ready(page)
      await hook(page, `fail=${fail}`)
      await submit(page).click()
      const box = page.getByTestId('fw-refusal')
      await expect(box).toBeVisible()
      if (found) {
        await expect(box).toContainText('Not known')
        await expect(box).toContainText(found)
        await expect(box).toContainText('Whether the change was saved is not known.')
        await expect(submit(page)).toHaveCount(0)
        await expect(page.getByTestId('fw-check-again')).toHaveCount(0)
        for (const k of ['Enter', 'Space']) await page.keyboard.press(k)
      } else {
        await expect(box).toContainText('Proxmox refused')
        await expect(box).not.toContainText('Not known')
        await expect(submit(page)).toHaveCount(1) // it may be sent again: nothing was saved
      }
      await expect(page.locator('body')).not.toContainText(/nothing was saved/i)
      expect(await writes(page)).toBe(before + 1)
      await hook(page, 'fail=none')
    }
  })
}

test('no NIC is filtered: the words do not speak of filtered ones', async ({ page }) => {
  await start(page, ['vmid=251&elsewhere=one-rule&nics=off'])
  await pick(page, 'Rule 0', 'delete')
  await expect(page.getByTestId('fw-not-filtered')).toHaveText('Not filtered: net0')
  await expect(closed(page)).not.toContainText('on the filtered NICs', { timeout: 1500 })
})

test('the cluster\'s firewall is off, so everything comes in: the words do not say that nothing is accepted "as before"', async ({ page }) => {
  await start(page, ['vmid=251&elsewhere=no-rules'])
  const inbound_after = { policy_in: 'DROP', accept_rules: [], closed_by: null, filters_now: false, why: ['cluster_off'], unfiltered_nics: [] }
  await page.route('**/firewall/check', (r) => r.fulfill({ json: { ok: true, confirm_needed: false, was_closed: true, inbound_after } })) // the API's answer then: fwguard.py looks at the cluster only for filters_now
  await page.getByTestId('fw-edit-options').click()
  await page.getByTestId('fw-opt-macfilter').selectOption('on')
  await expect(closed(page)).toBeVisible()
  await expect(closed(page)).not.toContainText('No inbound connection is accepted', { timeout: 1500 })
})
