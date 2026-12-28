// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, the tests of a last independent review: the same change a second time, in the page. A test
// named after a finding showed that fault until it was fixed.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const TAB = '/c/acme-lab/guests/251/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await (await page.request.get('/__mock/writes')).json()).map((w) => `${w.method} ${w.path.split('/firewall')[1]}${w.body.to == null ? '' : ` to ${w.body.to}`}`)
async function start(page, more = []) {
  await page.goto('/__mock/session?role=admin')
  await hook(page, 'guard=ok&vmid=251&contract=1')
  for (const q of more) await hook(page, q)
  await page.goto(TAB)
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
}
const submit = (page) => page.getByTestId('fw-submit')
const dialog = (page) => page.getByRole('dialog')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const off = (page) => expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
async function pick(page, menu, action) {
  await page.getByRole('button', { name: `${menu}: actions`, exact: true }).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}
async function newRule(page, comment = 'Once') {
  await page.getByTestId('fw-add-rule').click()
  await page.getByTestId('fw-f-comment').fill(comment)
}
const json = (status, body) => (r) => r.fulfill({ status, json: body })
const CHANGED = { error: 'changed', detail: 'This guest\'s firewall was changed in the meantime. Nothing was saved: look at the current values and try again.' }
const DISK = { error: 'pve_refused', upstream_status: 500, detail: 'unable to write file: input/output error' }
/** The first write is saved and answered with this; later ones go through. */
async function lose(page, url, answer) {
  let n = 0
  await page.route(url, async (r) => { if (n++) return r.continue(); await r.fetch(); return answer(r) })
}
/** Everything a person can press in the dialog that is open. */
async function insist(page) {
  await page.waitForTimeout(1500)
  if (await submit(page).count()) {
    await submit(page).click({ force: true, timeout: 1000 }).catch(() => {})
    await page.waitForTimeout(700)
  }
  for (const k of ['Enter', 'Space']) await page.keyboard.press(k)
  await page.waitForTimeout(700)
}

test.describe('Proxmox saved it and answered 500; the API says "changed", or that it was refused', () => {
  for (const [what, menu, action, url, want] of [
    ['a move', 'Rule 0', 'down', '**/rules/0/move', 'POST /rules/0/move to 1'],
    ['a deletion', 'Rule 1', 'delete', '**/firewall/rules/1', 'DELETE /rules/1'],
    ['turning a rule off', 'Rule 1', 'toggle', '**/firewall/rules/1', 'PUT /rules/1'],
  ]) {
    test(`${what} is not made a second time`, async ({ page }) => {
      await start(page, ['vmid=251&elsewhere=insert'])
      await pick(page, menu, action)
      await ready(page)
      await lose(page, url, json(409, CHANGED))
      await submit(page).click()
      await insist(page)
      expect(await writes(page)).toEqual([want])
    })
  }

  test('finding 1: a new rule is made twice by the same button', async ({ page }) => {
    await start(page)
    await newRule(page)
    await ready(page)
    await lose(page, '**/firewall/rules', json(502, DISK))
    await submit(page).click()
    await insist(page)
    expect(await writes(page)).toEqual(['POST /rules'])
  })
})

test('finding 2: a new rule that was saved, and the answer "changed" to the same request sent again by a browser or a proxy: the button makes it twice', async ({ page }) => {
  await start(page)
  await newRule(page)
  await ready(page)
  await lose(page, '**/firewall/rules', json(409, CHANGED))
  await submit(page).click()
  await insist(page)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('another tab of the same browser with the rows from before: a move is not made a second time there', async ({ page, context }) => {
  await start(page, ['vmid=251&elsewhere=insert'])
  const other = await context.newPage()
  await other.goto(TAB)
  await expect(other.getByTestId('vm-firewall')).toBeVisible()
  await pick(page, 'Rule 0', 'down')
  await ready(page)
  await hook(page, 'fail=lost-596')
  await submit(page).click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await hook(page, 'fail=none')
  await pick(other, 'Rule 0', 'down')
  await insist(other)
  expect(await writes(other)).toEqual(['POST /rules/0/move to 1'])
})

test('another tab does not know that the outcome is not known, but it shows the new rule before it can be added there', async ({ page, context }) => {
  await start(page)
  const other = await context.newPage()
  await other.goto(TAB)
  await newRule(page)
  await ready(page)
  await hook(page, 'fail=lost-596')
  await submit(page).click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await hook(page, 'fail=none')
  await newRule(other)
  await expect(other.getByTestId('fw-changed')).toBeVisible()
  await expect(other.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('the guest is left for another one while a new rule saves, and opened again: nothing can be sent before the answer, nor from the old rows', async ({ page }) => {
  await start(page)
  await newRule(page)
  await ready(page)
  let give
  const held = new Promise((ok) => { give = ok })
  let n = 0
  await page.route('**/firewall/rules', async (r) => { if (n++) return r.continue(); await r.fetch(); await held; return r.abort() })
  await submit(page).click()
  await page.keyboard.press('Escape')
  await expect(dialog(page)).toHaveCount(0)
  await page.waitForTimeout(300) // left within some ms, the page would not have taken in that the dialog is closed, and opens it again
  await page.evaluate(() => { history.pushState(null, '', '/c/acme-lab/guests/252/firewall'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
  await expect(page.getByTestId('fw-add-rule')).not.toHaveAttribute('aria-disabled', 'true') // the other guest is not held up
  await page.goBack()
  await expect(page.getByRole('button', { name: 'Rule 0: actions', exact: true })).toBeVisible()
  await newRule(page)
  await expect(submit(page)).toHaveAccessibleDescription('Another change of this guest is being saved.')
  await page.getByTestId('fw-f-comment').press('Enter')
  give()
  await expect(submit(page)).toHaveAccessibleDescription(/Read only|Another change/)
  await insist(page)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('Back and Forward while the dialog says that the outcome is not known: the dialog that comes back cannot send', async ({ page }) => {
  await start(page)
  await newRule(page)
  await ready(page)
  await hook(page, 'fail=lost-596')
  await submit(page).click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await hook(page, 'fail=none')
  await page.evaluate(() => { history.pushState(null, '', '/c/acme-lab/guests/252/firewall'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByTestId('fw-add-rule')).toBeVisible()
  await expect(dialog(page)).toHaveCount(0)
  await page.goBack()
  await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
  if (await dialog(page).count()) await expect(submit(page)).toHaveAccessibleDescription('Read only: see the reason above.')
  await insist(page)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('finding 5: a dialog that was open when the guest was left does not open by itself when the person comes back', async ({ page }) => {
  await start(page)
  await newRule(page, 'Typed')
  await page.evaluate(() => { history.pushState(null, '', '/c/acme-lab/guests/252/firewall'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('web2')
  await expect(dialog(page)).toHaveCount(0)
  await page.goBack()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('web1')
  await page.waitForTimeout(500)
  expect(await page.locator('dialog[open]').count()).toBe(0)
})

test('point 3: the first write is refused while a second dialog is open: that one can send, once', async ({ page }) => {
  await start(page)
  await newRule(page, 'First')
  await ready(page)
  let n = 0
  await page.route('**/firewall/rules', async (r) => { if (n++) return r.continue(); await new Promise((ok) => setTimeout(ok, 2500)); return json(502, DISK)(r) })
  await submit(page).click()
  await page.keyboard.press('Escape')
  await newRule(page, 'Second')
  await off(page)
  await ready(page)
  await submit(page).dblclick().catch(() => {})
  await expect(dialog(page)).toHaveCount(0)
  await page.keyboard.press('Enter')
  await page.waitForTimeout(500)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('a read that began before the outcome does not open the page again', async ({ page }) => {
  await start(page)
  await newRule(page)
  await ready(page)
  let hold = true
  const waiting = []
  // every read of the page is answered with what stood there when it was asked, late
  await page.route('**/vms/node1/251/firewall', async (r) => { const answer = await r.fetch(); if (hold) await new Promise((ok) => waiting.push(ok)); await r.fulfill({ response: answer }) })
  let give
  await page.route('**/firewall/rules', async (r) => { await new Promise((ok) => { give = ok }); await r.fetch(); await r.abort() })
  await submit(page).click()
  await expect.poll(() => !!give).toBe(true)
  give()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await page.getByTestId('fw-cancel').click()
  await expect(page.getByTestId('fw-blocked')).toContainText('The firewall was not read again after that.')
  await expect(page.getByTestId('fw-add-rule')).toHaveAttribute('aria-disabled', 'true')
  hold = false
  waiting.forEach((ok) => ok())
  await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
  await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('the typed name after an unknown outcome: it is not kept, and it is typed again for the next change', async ({ page }) => {
  await start(page, ['vmid=251&elsewhere=closed-above'])
  await page.getByTestId('fw-add-rule').click()
  await page.getByTestId('fw-f-action').selectOption('DROP')
  await page.getByTestId('fw-confirm').fill('web1')
  await ready(page)
  await hook(page, 'fail=lost-504')
  await submit(page).click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await expect(page.getByTestId('fw-confirm')).toHaveCount(0)
  await hook(page, 'fail=none')
  await page.getByTestId('fw-cancel').click()
  await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
  await hook(page, 'vmid=251&elsewhere=closed-above') // the change was saved, so the guest is closed: somebody opens it again, else no name is asked for
  await page.reload() // else the page may still show the DROP as rule 0, and the dialog says that the same rule is there already
  await expect(page.getByTestId('fw-add-rule')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('fw-add-rule').click()
  await page.getByTestId('fw-f-action').selectOption('DROP')
  await expect(page.getByTestId('fw-confirm')).toHaveValue('')
  await off(page)
  expect(await writes(page)).toEqual(['POST /rules'])
})

test('read only because of an unknown outcome and because of the guard: both are said, and the guard stays when the first is over', async ({ page }) => {
  await start(page)
  await pick(page, 'Rule 0', 'down')
  await ready(page)
  await page.route('**/vms/node1/251/firewall', (r) => r.abort())
  await hook(page, 'fail=lost-502')
  await submit(page).click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await page.getByTestId('fw-cancel').click()
  await expect(page.getByTestId('fw-blocked')).toContainText('Not known whether it was saved')
  await hook(page, 'cluster=offline')
  await page.unroute('**/vms/node1/251/firewall')
  await page.reload()
  await expect(page.getByTestId('fw-blocked')).toContainText('Offline: node3.')
  await expect(page.getByTestId('fw-blocked')).not.toContainText('Not known whether')
  await expect(page.getByTestId('fw-add-rule')).toHaveAttribute('aria-disabled', 'true')
  expect(await writes(page)).toEqual(['POST /rules/0/move to 1'])
})
