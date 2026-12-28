// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, UI half: the tests of a second independent review. A test
// with the number of a finding failed until that was fixed.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const TAB = '/c/acme-lab/guests/251/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
async function start(page, more = [], role = 'admin') {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, 'guard=ok&vmid=251&contract=1')
  for (const q of more) await hook(page, q)
  await page.goto(TAB)
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
}
const submit = (page) => page.getByTestId('fw-submit')
const dialog = (page) => page.getByRole('dialog')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const blocked = (page) => expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
async function pick(page, menu, action) {
  await page.getByRole('button', { name: `${menu}: actions`, exact: true }).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}
/** The dialog has said its last word: the person presses the button if it can be pressed. */
async function pressAgain(page) {
  await page.waitForTimeout(1500)
  if (await submit(page).count()) { await submit(page).click({ force: true, timeout: 1000 }).catch(() => {}); await page.waitForTimeout(500) }
}
const json = (status, body) => (r) => r.fulfill({ status, json: body })
const CHANGED = { error: 'changed', detail: 'This guest\'s firewall was changed in the meantime. Nothing was saved: look at the current values and try again.' }

test.describe('the same change a second time', () => {
  // app/fwwrite.py, refused_by_proxmox: after ANY refusal, a 596 too, it compares the digest with a fresh read. The change itself has moved it
  test('N1: a node loses another (596) after it saved a move, and the API calls that "changed": the button does not move the rule once more', async ({ page }) => {
    await start(page, ['vmid=251&elsewhere=insert'])
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    let n = 0
    await page.route('**/rules/*/move', async (r) => { if (n++) return r.continue(); await r.fetch(); return json(409, CHANGED)(r) })
    await submit(page).click()
    await pressAgain(page)
    expect((await writes(page)).map((w) => [w.path.split('/firewall')[1], w.body.to])).toEqual([['/rules/0/move', 1]])
  })

  test('N2: the outcome of a move is not known and the page could not read again: opening the dialog once more does not move it twice', async ({ page }) => {
    await start(page, ['vmid=251&elsewhere=insert'])
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    let down = false
    await page.route('**/vms/node1/251/firewall', (r) => (down ? r.abort() : r.continue()))
    let n = 0
    await page.route('**/rules/*/move', async (r) => { if (n++) return r.continue(); await r.fetch(); down = true; return r.abort() })
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await page.waitForTimeout(300)
    await page.getByTestId('fw-cancel').click()
    down = false // the connection is back; the page still shows the rows from before
    // until it has read again the tab says so, and no dialog opens
    await expect(page.getByTestId('fw-blocked')).toContainText('Not known whether it was saved: Move rule 0, web1.')
    const menu = page.getByRole('button', { name: 'Rule 0: actions', exact: true })
    await expect(menu).toHaveAttribute('aria-disabled', 'true')
    await menu.click({ force: true })
    for (const k of ['Enter', 'Space', 'ArrowDown']) await page.keyboard.press(k)
    await expect(page.locator('dialog[open], [role=menu]')).toHaveCount(0)
    await pressAgain(page)
    expect((await writes(page)).map((w) => [w.path.split('/firewall')[1], w.body.to])).toEqual([['/rules/0/move', 1]])
  })

  test('N2: the dialog is closed while a move saves, and opened again before the answer: it does not move it twice', async ({ page }) => {
    await start(page, ['vmid=251&elsewhere=insert'])
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    let n = 0
    await page.route('**/rules/*/move', async (r) => { if (n++) return r.continue(); const answer = await r.fetch(); await new Promise((ok) => setTimeout(ok, 4000)); return r.fulfill({ response: answer }) })
    await submit(page).click()
    await page.keyboard.press('Escape')
    await expect(dialog(page)).toHaveCount(0)
    await pick(page, 'Rule 0', 'down')
    await pressAgain(page)
    expect((await writes(page)).map((w) => [w.path.split('/firewall')[1], w.body.to])).toEqual([['/rules/0/move', 1]])
  })

  test('N3: a proxy gives up with JSON of its own (504): that is not known either', async ({ page }) => {
    await start(page, ['vmid=251&elsewhere=insert'])
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    let n = 0
    await page.route('**/rules/*/move', async (r) => { if (n++) return r.continue(); await r.fetch(); return json(504, { error: 'Gateway Timeout', status: 504 })(r) })
    await submit(page).click()
    await pressAgain(page)
    expect((await writes(page)).map((w) => [w.path.split('/firewall')[1], w.body.to])).toEqual([['/rules/0/move', 1]])
  })

  for (const [what, answer] of [
    ['an empty 502', (r) => r.fulfill({ status: 502, body: '' })], ['a 503 with text', (r) => r.fulfill({ status: 503, contentType: 'text/plain', body: 'no available server' })],
    ['200 cut in the middle', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"ok": true, "fire' })], ['200 with something else', json(200, { hello: 1 })], ['200 null', json(200, null)], ['204', (r) => r.fulfill({ status: 204 })],
    ...[502, 503, 504, 596, 597, 598, 599].map((s) => [`Proxmox ${s}`, json(502, { error: 'pve_refused', upstream_status: s, detail: 'x' })]),
  ]) {
    test(`a new rule, saved, and then ${what}: no button, Enter, Escape or poll makes it twice`, async ({ page }) => {
      await start(page)
      await page.getByTestId('fw-add-rule').click()
      await page.getByTestId('fw-f-comment').fill('Once')
      await ready(page)
      await page.route('**/firewall/rules', async (r) => { await r.fetch(); return answer(r) })
      await page.getByTestId('fw-f-comment').press('Enter')
      const box = page.getByTestId('fw-refusal')
      await expect(box).toContainText('Whether the change was saved is not known.')
      await expect(box).toBeFocused()
      await expect(submit(page)).toHaveCount(0)
      for (const k of ['Enter', 'Space', 'Tab', 'Enter']) await page.keyboard.press(k) // Tab goes to Close (the X is before the content)
      await expect(dialog(page)).toHaveCount(0)
      await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
      expect(await writes(page)).toHaveLength(1)
    })
  }
})

test('N4: a field is changed while the write is under way: the refusal of that write is still said', async ({ page }) => {
  await start(page)
  await pick(page, 'Rule 1', 'edit')
  await page.getByTestId('fw-f-comment').fill('One')
  await ready(page)
  await page.route('**/firewall/rules/1', async (r) => { await new Promise((ok) => setTimeout(ok, 600)); await json(502, { error: 'pve_refused', upstream_status: 500, detail: 'disk full' })(r) })
  await submit(page).click()
  await page.getByTestId('fw-f-comment').fill('One more')
  await page.waitForTimeout(800)
  await ready(page)
  await expect(page.locator('body')).toContainText('disk full', { timeout: 1500 })
})

test('what is sent is what the last passed check was asked about, whatever is typed in between', async ({ page }) => {
  await start(page)
  const checks = []
  const sent = []
  await page.route('**/firewall/check', async (r) => {
    const { op: _o, ...asked } = r.request().postDataJSON()
    await new Promise((ok) => setTimeout(ok, (checks.length % 3) * 250)) // answers overtake each other
    const answer = await r.fetch()
    checks.push({ asked, ok: answer.ok() })
    await r.fulfill({ response: answer })
  })
  page.on('request', (r) => { if (r.method() === 'PUT') sent.push({ body: r.postDataJSON(), passed: checks.filter((c) => c.ok).map((c) => JSON.stringify(c.asked)) }) })
  await page.getByTestId('fw-edit-options').click()
  const values = { policy_in: ['ACCEPT', 'REJECT'], dhcp: ['on', 'off', ''], radv: ['on', ''], policy_out: ['REJECT', 'ACCEPT'] }
  for (let i = 0; i < 40; i++) {
    const [k, v] = Object.entries(values)[i % 4]
    if (await submit(page).count() === 0) break
    await page.getByTestId(`fw-opt-${k}`).selectOption(v[i % v.length], { timeout: 1000 }).catch(() => {})
    if (i % 5 === 4) { await page.waitForTimeout(i * 20); await submit(page).click({ force: true, timeout: 500 }).catch(() => {}) }
  }
  // The last forced click may have been taken: then the dialog closes by itself, at any moment, and there is nothing left to press.
  await expect(async () => {
    if (!sent.length) await submit(page).click({ timeout: 1000 })  // waits until the button can be pressed
    await expect(dialog(page)).toHaveCount(0, { timeout: 2000 })
  }).toPass({ timeout: 20_000 })
  expect(sent).toHaveLength(1)
  expect(sent[0].passed).toContain(JSON.stringify(sent[0].body))
})

test('the typed name: empty at first, not taken with other spelling, gone when the change is another', async ({ page }) => {
  await start(page, ['vmid=251&elsewhere=closed-above'])
  await pick(page, 'Rule 0', 'delete')
  const name = page.getByTestId('fw-confirm')
  await expect(name).toHaveValue('')
  await expect(submit(page)).toBeVisible()
  for (const wrong of ['WEB1', 'web1 ', ' web1', 'web']) {
    await name.fill(wrong)
    await name.press('Enter')
    await blocked(page)
  }
  await name.fill('web1')
  await ready(page)
  await page.getByTestId('fw-cancel').click()
  await pick(page, 'Rule 0', 'delete')
  await expect(name).toHaveValue('')
  await page.getByTestId('fw-cancel').click()
  await page.getByTestId('fw-add-rule').click()
  await page.getByTestId('fw-f-action').selectOption('DROP')
  await name.fill('web1')
  await ready(page)
  await page.getByTestId('fw-f-action').selectOption('REJECT')
  await expect(name).toHaveValue('')
  await blocked(page)
  expect(await writes(page)).toEqual([])
})

const STANDING = [
  ['guard_not_set', ['guard=unset']], ['console_guest', ['vmid=251&case=console']], ['console_guest_unknown', ['vmid=251&case=agent']], ['console_guest, stated', ['console_guest=251']],
  ['console_guest_missing', ['console_guest=104']], ['console_guest_missing, stopped', ['console_guest=252&stated=stopped']], ['console_guest_missing, a template', ['console_guest=901']],
  ['console_guest_missing, unread', ['console_guest=252&stated=unread']], ['cluster_not_whole, offline', ['cluster=offline']], ['cluster_not_whole, no quorum', ['cluster=no-quorum']], ['cluster_not_whole, unread', ['cluster=unread']],
]
for (const [what, more] of STANDING) {
  test(`read only, ${what}: no control acts, by mouse, key or link`, async ({ page }) => {
    await start(page, more)
    const sent = []
    page.on('request', (r) => { if (r.method() !== 'GET') sent.push(r.url()) })
    await expect(page.getByTestId('fw-blocked')).toContainText('Fix:')
    const buttons = page.getByTestId('vm-firewall').getByRole('button').filter({ hasNotText: 'Not active only' })
    expect(await buttons.count()).toBe(15)
    for (const b of await buttons.all()) {
      await expect(b).toHaveAttribute('aria-describedby', 'fw-blocked')
      await b.click({ force: true })
      await b.dispatchEvent('click')
      for (const k of ['Enter', 'Space', 'ArrowDown', 'ContextMenu']) await page.keyboard.press(k)
    }
    await expect(page.locator('dialog[open], [role=menu]')).toHaveCount(0)
    await page.goto(`${TAB}?op=rule_add#fw-add-rule`)
    await expect(page.getByTestId('fw-blocked')).toBeVisible()
    await expect(dialog(page)).toHaveCount(0)
    expect(sent).toEqual([])
  })
}

test('the keyboard in a refused dialog: the refusal is one stop, the order is the one on the screen, and Escape gives the focus back', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 })
  await start(page, ['vmid=251&case=locked'])
  await pick(page, 'Rule 1', 'delete')
  await expect(page.getByTestId('fw-refusal')).toBeVisible()
  await expect(page.getByTestId('fw-cancel')).toBeFocused()
  const seen = []
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press('Tab')
    seen.push(await page.evaluate(() => { const e = document.activeElement; return e.dataset.testid ?? e.getAttribute('aria-label') ?? e.tagName }))
  }
  const at = seen.indexOf('fw-refusal')
  expect(seen[at - 1]).toBe('Close dialog')
  expect(seen.slice(at, at + 4)).toEqual(['fw-refusal', 'fw-check-again', 'fw-cancel', 'fw-submit'])
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: 'Rule 1: actions' })).toBeFocused()
})

// every state of a dialog: [name, hooks, how to get there]
const long = `a${'m'.repeat(63)}`
const withLong = async (page) => {
  const d = (await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()).data
  await page.request.post('/api/v1/vms/node1/251/firewall/aliases', { headers: { 'X-Overvisor-Intent': '1' }, data: { digest: d.aliases[0].digest, name: long, cidr: '10.20.0.90' } })
  await page.reload()
}
// after the page is there: with the reason known from the start, the tab would be read only
const refusedBy = (more) => [[], async (p) => { for (const q of more) await hook(p, q); await pick(p, 'Rule 1', 'delete'); await expect(p.getByTestId('fw-refusal')).toBeVisible() }]
const STATES = [
  ['options', [], (p) => p.getByTestId('fw-edit-options').click()],
  ['rule-add', [], (p) => p.getByTestId('fw-add-rule').click()],
  ['rule-add-closes', [], async (p) => { await p.getByTestId('fw-add-rule').click(); await p.getByTestId('fw-f-action').selectOption('DROP'); await expect(p.getByTestId('fw-confirm')).toBeVisible() }],
  ['rule-add-error', [], async (p) => { await p.getByTestId('fw-add-rule').click(); await p.getByTestId('fw-f-proto').selectOption('tcp'); await p.getByTestId('fw-f-dport').fill('99999'); await expect(p.getByTestId('fw-field-error')).toBeVisible() }],
  ['rule-edit-icmp-macro', ['vmid=251&elsewhere=icmp&pos=1'], async (p) => { await pick(p, 'Rule 1', 'edit'); await p.getByTestId('fw-f-macro').selectOption('SSH'); await expect(p.getByTestId('fw-refusal')).toBeVisible() }],
  ['rule-move', [], (p) => pick(p, 'Rule 0', 'down')],
  ['rule-toggle', [], (p) => pick(p, 'Rule 1', 'toggle')],
  ['rule-delete-name', ['vmid=251&elsewhere=one-rule'], async (p) => { await pick(p, 'Rule 0', 'delete'); await p.getByTestId('fw-confirm').fill('web1') }],
  ['alias-add', [], (p) => p.getByTestId('fw-add-alias').click()],
  ['alias-delete-long', [], async (p) => { await withLong(p); await pick(p, `Alias ${long}`, 'delete') }],
  ['alias-reserved', ['vmid=251&elsewhere=filter-two'], (p) => pick(p, 'Alias spare', 'edit')],
  ['alias-in-use', ['vmid=251&elsewhere=use-spare'], (p) => pick(p, 'Alias spare', 'delete')],
  ['ipset-reserved', [], (p) => pick(p, 'IP set ipfilter-net0', 'edit')],
  ['ipset-add-reserved', [], async (p) => { await p.getByTestId('fw-add-ipset').click(); await p.getByTestId('fw-f-name').fill('ipfilter-net1'); await expect(p.getByTestId('fw-field-error')).toBeVisible() }],
  ['entry-add', [], (p) => pick(p, 'IP set members', 'add-entry')],
  ['entry-delete', [], (p) => pick(p, 'Entry 2001:db8::68 of members', 'delete')],
  ['refused-agent', ...refusedBy(['vmid=251&case=agent'])],
  ['refused-stated-unread', ...refusedBy(['console_guest=252&stated=unread'])],
  ['refused-disagree', ...refusedBy(['vmid=251&case=console&console_guest=outside'])],
  ['refused-offline', ...refusedBy(['cluster=offline'])],
  ['unknown', [], async (p) => { await pick(p, 'Rule 0', 'down'); await ready(p); await hook(p, 'fail=lost-node'); await submit(p).click(); await expect(p.getByTestId('fw-refusal')).toContainText('Not known') }],
  ['gone', [], async (p) => { await pick(p, 'Rule 1', 'delete'); await ready(p); await hook(p, 'vmid=251&elsewhere=delete&pos=1'); await submit(p).click(); await expect(p.getByTestId('fw-gone')).toBeVisible() }],
  ['changed', [], async (p) => { await p.getByTestId('fw-edit-options').click(); await p.getByTestId('fw-opt-dhcp').selectOption('on'); await ready(p); await hook(p, 'vmid=251&elsewhere=options'); await submit(p).click(); await expect(p.getByTestId('fw-changed')).toContainText('The values below') }],
  ['not-read', [], async (p) => {
    await p.getByTestId('fw-edit-options').click(); await p.getByTestId('fw-opt-dhcp').selectOption('on'); await ready(p)
    await p.route('**/vms/node1/251/firewall', json(503, { error: 'cluster_unreachable' })); await hook(p, 'vmid=251&elsewhere=options'); await submit(p).click()
    await expect(p.getByTestId('fw-changed')).toContainText('could not be read again', { timeout: 8000 }); await p.unroute('**/vms/node1/251/firewall')
  }],
]
const measure = (page, name) => page.evaluate((n) => {
  const d = document.querySelector('dialog[open]')
  const box = d.getBoundingClientRect()
  const region = d.querySelector('[data-scroll-region]')
  const out = [...d.querySelectorAll('button, input, select, td, th, h2')].map((e) => [e, e.getBoundingClientRect()]).filter(([, r]) => r.width && (r.left < box.left - 0.5 || r.right > box.right + 0.5)).map(([e]) => `${n}: ${e.tagName} ${e.textContent.slice(0, 20)} is cut off`)
  if (region.scrollWidth > region.clientWidth) out.push(`${n}: the dialog scrolls sideways`)
  if (document.documentElement.scrollWidth > innerWidth) out.push(`${n}: the page scrolls sideways`)
  if (box.bottom > innerHeight || box.top < 0) out.push(`${n}: the dialog is higher than the screen`)
  for (const b of d.querySelectorAll('[data-testid=fw-cancel], [data-testid=fw-submit]')) { const r = b.getBoundingClientRect(); if (r.bottom > innerHeight || r.top < 0) out.push(`${n}: ${b.textContent} is out of sight`) }
  return out
}, name)
for (const theme of ['light', 'dark']) for (const [name, more, open] of STATES) {
  test(`a dialog at 320, 390, 768 and 1440 px, ${theme}: ${name}: nothing is cut off, every button is in sight, axe finds nothing`, async ({ page }) => {
    await setTheme(page, theme)
    await start(page, more)
    await open(page)
    await expect(dialog(page).getByText('Checking…')).toHaveCount(0)
    await expect(submit(page).getByTestId('spinner')).toHaveCount(0)
    const bad = []
    for (const width of [1440, 768, 390, 320]) {
      await page.setViewportSize({ width, height: width < 768 ? 700 : 900 })
      await page.waitForTimeout(200) // colours change over 150 ms
      bad.push(...await measure(page, `${width} px`), ...(await new AxeBuilder({ page }).include('dialog').analyze()).violations.map((v) => `${width} px: ${v.id}: ${v.nodes[0].target}`))
    }
    expect(bad).toEqual([])
  })
}

for (const theme of ['light', 'dark']) for (const [what, more] of [['with an IP filter that names an alias', ['vmid=251&elsewhere=filter-two']], ['read only', ['console_guest=252&stated=unread']]]) {
  test(`the tab at 320, 390, 768 and 1440 px, ${theme}, ${what}: the page does not scroll sideways, axe finds nothing`, async ({ page }) => {
    await setTheme(page, theme)
    await start(page, more)
    const bad = []
    for (const width of [1440, 768, 390, 320]) {
      await page.setViewportSize({ width, height: 900 })
      await page.waitForTimeout(200)
      if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) bad.push(`${width} px: the page scrolls sideways`)
      bad.push(...(await new AxeBuilder({ page }).include('[data-testid=vm-firewall]').analyze()).violations.map((v) => `${width} px: ${v.id}: ${v.nodes[0].target}`))
    }
    expect(bad).toEqual([])
  })
}
