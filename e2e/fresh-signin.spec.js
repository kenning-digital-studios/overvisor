// SPDX-License-Identifier: AGPL-3.0-or-later
// A fresh sign-in to Overvisor before a risky change: the pve build against the mock API (e2e/mock-personpve.mjs, /__mock/freshsignin). The question over
// whatever is open, the small window, and the sign-in to Proxmox right after it. FRESH_SHOTS=<directory> also writes the pictures there.
import { readFileSync } from 'node:fs'
import AxeBuilder from '@axe-core/playwright'
import { test as base } from '@playwright/test'
import { expect, menuItem, rowMenuItem, setTheme } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`
const SHOTS = process.env.FRESH_SHOTS
const PHONE = { width: 390, height: 844 }
const EXAMPLE = JSON.parse(readFileSync(new URL('../api/tests/freshsignin.example.json', import.meta.url), 'utf8'))
const WHY = 'Deleting, restoring and network or firewall changes need a sign-in from the last 10 minutes.'

// As in personpve-changes.spec.js: the provider is https on the mock's own port, where only http is served.
const test = base.extend({
  context: async ({ context }, use) => {
    const foreign = []
    context.on('request', (req) => { const u = req.url(); if (!u.startsWith(`${LIVE}/`) && !u.startsWith(`${PROVIDER}?`) && !/^(?:data|blob):/.test(u)) foreign.push(u) })
    await context.route(`${PROVIDER}?*`, async (route) => route.fulfill({ response: await route.fetch({ url: route.request().url().replace('https:', 'http:') }) }))
    await use(context)
    expect(foreign, 'requests to other hosts').toEqual([])
  },
})
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', serviceWorkers: 'block', timezoneId: 'UTC' })

const question = (page) => page.getByRole('dialog', { name: 'Sign in again to go on' })
const proxmox = (page) => page.getByRole('dialog', { name: 'Sign in to Proxmox' })
const act = (at) => at.getByTestId('pve-signin')
const says = (at) => at.getByTestId('pve-signin-says')
const get = async (page, path) => { const r = await page.request.get(path); expect(r.ok()).toBe(true); return r.json() }
const fresh = (page, query = '') => get(page, `/__mock/freshsignin?${query}`)
/** What the API was asked to change, and how it answered: null is accepted. */
const tried = async (page) => (await fresh(page)).tried.map((t) => t.refused)
const shot = async (page, name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` }) }
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
const axe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
async function start(page, query = 'mode=fresh') {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await get(page, '/__mock/ha?vmid=266&state=stopped')
  await get(page, '/__mock/network02?on=1')
  await get(page, '/__mock/sdn02?on=1&clean=1')
  await get(page, '/__mock/firewall?guard=ok&vmid=251&contract=1')
  if (query) await fresh(page, query)
}
const enabled = (at) => expect(at).not.toHaveAttribute('aria-disabled', 'true')

// kind: [where, open and fill in, the button that sends, the field that must stay, its value]
const DIALOGS = {
  'delete a VM': ['/guests/266', async (p) => {
    await (await menuItem(p, 'more', 'vm-delete')).click()
    await p.getByTestId('confirm-input').fill('queue2')
  }, 'confirm-submit', 'confirm-input', 'queue2'],
  restore: ['/guests/218/backups', async (p) => {
    await (await rowMenuItem(p, p.locator('[data-volid="local:backup/vzdump-qemu-218-2026_10_02-08_01_49.vma.zst"]'), 'backup-menu', 'backup-restore')).click()
    await p.getByTestId('restore-vmid').fill('4242')
  }, 'confirm-submit', 'restore-vmid', '4242'],
  'a firewall rule': ['/guests/251/firewall', async (p) => {
    await p.getByTestId('fw-add-rule').click()
    await p.getByTestId('fw-f-comment').fill('Monitoring')
    await enabled(p.getByTestId('fw-submit'))
  }, 'fw-submit', 'fw-f-comment', 'Monitoring'],
  "a node's network": ['/network/nodes?node=node4', async (p) => {
    await p.locator('[data-testid=net-iface][data-node=node4][data-iface=vmbr1]').getByTestId('net-menu').click()
    await p.getByTestId('net-menu-menu').getByTestId('net-do-edit').click()
    await p.getByTestId('net-f-mtu').fill('1400')
    await enabled(p.getByTestId('net-submit'))
  }, 'net-submit', 'net-f-mtu', '1400'],
  SDN: ['/network/sdn', async (p) => {
    await p.getByTestId('sdn-tab-menu').click()
    await p.getByTestId('sdn-tab-menu-menu').getByTestId('sdn-new-vnet').click()
    await p.getByTestId('net-f-id').fill('guest')
    await p.getByTestId('net-f-zone').selectOption('office')
    await p.getByTestId('net-f-tag').fill('70')
    await enabled(p.getByTestId('net-submit'))
  }, 'net-submit', 'net-f-id', 'guest'],
  "a VM's network card": ['/guests/214?panel=hw-edit&row=net:net0', (p) => p.getByTestId('hw-net-tag').fill('77'), 'hw-save', 'hw-net-tag', '77'],
  "a container's network card": ['/guests/312?panel=hw-edit&row=net0', (p) => p.getByLabel('VLAN tag').fill('77'), 'hw-save', 'hw-net-tag', '77'],
  "the removal of a container's network card": ['/guests/312?panel=hw-remove&row=net0', (p) => p.getByTestId('confirm-input').fill('ci1'), 'confirm-submit', 'confirm-input', 'ci1'],
  'an upload': ['/storage', async (p) => { // not a risky change today: with all=1 the API asks for it all the same
    await p.getByTestId('content-upload').click()
    await p.getByTestId('upload-file').setInputFiles({ name: 'tiny-test.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(64 * 1024, 7) })
  }, 'upload-start', 'upload-filename', 'tiny-test.iso', '&all=1'],
}

for (const [kind, [where, open, send, field, value, more = '']] of Object.entries(DIALOGS)) {
  const name = kind.replaceAll(/[ ']+/g, '-')
  test(`${kind}, off: no question, and the page does not ask about a sign-in`, async ({ page }) => {
    await start(page, '')
    const asked = []
    page.on('request', (r) => { if (r.url().includes('fresh-signin')) asked.push(r.url()) })
    await page.goto(`/c/acme-lab${where}`)
    await open(page)
    await page.getByTestId(send).click()
    await expect(page.getByTestId(field)).toHaveCount(0)
    await expect(question(page)).toHaveCount(0)
    expect(asked).toEqual([])
  })

  test(`${kind}: the question, what was typed stays, and the same button sends it`, async ({ page }) => {
    await start(page, `mode=fresh${more}`)
    await page.goto(`/c/acme-lab${where}`)
    await open(page)
    await page.getByTestId(send).click()
    await expect(question(page)).toContainText(WHY)
    await expect(question(page)).not.toContainText(/passkey|organisation/i)
    await expect(act(question(page))).toBeFocused()
    await shot(page, `question-${name}`)
    await page.keyboard.press('Enter')
    await expect(question(page)).toHaveCount(0)
    await expect(page.getByTestId(field)).toHaveValue(value)
    await expect(page.getByTestId(send)).toBeFocused()
    expect(await tried(page)).toEqual(['fresh_signin'])
    await page.getByTestId(send).click()
    await expect(page.getByTestId(field)).toHaveCount(0)
    await expect(question(page)).toHaveCount(0)
    expect(await tried(page)).toEqual(['fresh_signin', null])
  })

  test(`${kind}: both questions in a row, from the same dialog`, async ({ page }) => {
    await start(page, `mode=fresh${more}`)
    await get(page, '/__mock/personpve?case=not_signed_in&changes=1')
    await page.goto(`/c/acme-lab${where}`)
    await open(page)
    // an upload knows of the sign-in to Proxmox before it sends anything, so there that question comes first
    for (const ask of kind === 'an upload' ? [proxmox, question] : [question, proxmox]) {
      await page.getByTestId(send).click()
      await expect(ask(page)).toBeVisible()
      await expect(page.getByRole('dialog', { name: /^Sign in/ })).toHaveCount(1)
      await act(ask(page)).click()
      await expect(ask(page)).toHaveCount(0)
      await expect(page.getByTestId(field)).toHaveValue(value)
    }
    await page.getByTestId(send).click()
    await expect(page.getByTestId(field)).toHaveCount(0)
    await expect(page.getByRole('dialog', { name: /^Sign in/ })).toHaveCount(0)
  })
}

test("the apply of a node's network asks; giving up the wait after it and throwing away what is staged never do", async ({ page }) => {
  await start(page, '')
  await get(page, '/__mock/network02?on=1&time=300&apply=no_answer')
  const [where, open, send] = DIALOGS["a node's network"]
  await page.goto(`/c/acme-lab${where}`)
  const staged = async (button) => {
    await page.locator('[data-testid=net-node][data-node=node4]').getByTestId('net-node-menu').click()
    await page.getByTestId('net-node-menu-menu').getByTestId('net-do-staged').click()
    await page.getByTestId(button).click()
    await page.getByTestId('net-confirm').fill('node4')
    await page.getByTestId(send).click()
  }
  const stage = async () => { await open(page); await page.getByTestId(send).click(); await expect(page.getByTestId('net-dialog')).toHaveCount(0) }
  await stage()
  await fresh(page, 'mode=fresh')
  await staged('net-throw')
  await expect(page.getByTestId('net-throw-dialog')).toHaveCount(0)
  await expect(question(page)).toHaveCount(0)
  await fresh(page, 'mode=off')
  await page.goto(`/c/acme-lab${where}`)
  await stage()
  await fresh(page, 'mode=fresh')
  await staged('net-apply')
  await expect(question(page)).toBeVisible()
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await expect(page.getByTestId('net-confirm')).toHaveValue('node4')
  await page.getByTestId(send).click()
  await expect(page.getByTestId('net-confirm-state')).toContainText('No answer: node4', { timeout: 15_000 })
  await fresh(page, 'mode=fresh') // the ten minutes are over
  await page.goto(`/c/acme-lab${where}`)
  await page.getByTestId('net-stop').click({ timeout: 15_000 })
  await page.getByTestId('net-confirm').fill('node4')
  await page.getByTestId(send).click()
  await expect(page.getByTestId('net-stop-dialog')).toHaveCount(0)
  await expect(question(page)).toHaveCount(0)
})

/** The question over the deletion of a VM. */
async function asked(page, query) {
  await start(page, query)
  const [where, open, send] = DIALOGS['delete a VM']
  await page.goto(`/c/acme-lab${where}`)
  await open(page)
  await page.getByTestId(send).click()
}
async function press(page) {
  const popup = page.waitForEvent('popup')
  await act(question(page)).click()
  return popup
}

/** Presses a button that ends in its own window being closed: a click that the closing cuts off is no failure. */
async function lastClick(w, name) {
  const closed = w.waitForEvent('close')
  await w.getByRole('button', { name }).click().catch((e) => { if (!w.isClosed()) throw e })
  await closed
}

for (const [fail, { problem }] of Object.entries(EXAMPLE.callback.failures).filter(([, f]) => f.problem)) {
  test(`${fail}: its sentence in the window and in the question`, async ({ page }) => {
    await asked(page, `mode=${fail === 'other_context' ? 'acrs' : 'fresh'}&fail=${fail}`)
    const w = await press(page)
    await expect(w.getByRole('heading')).toHaveText('Not signed in again')
    await expect(w.getByRole('alert')).toHaveText(problem)
    await expect(says(question(page))).toHaveText(problem)
    if (fail !== 'wrong_person') return
    await axe(w)
    await shot(w, 'window-wrong-person')
    await shot(page, 'wrong-person')
    await lastClick(w, 'Close')
    await fresh(page, 'mode=fresh') // with the right account
    await press(page)
    await expect(question(page)).toHaveCount(0)
  })
}
for (const no of ['provider_down', 'too_many']) {
  test(`it does not begin, ${no}: said, and the window goes`, async ({ page }) => {
    await asked(page, `mode=fresh&refuse=${no}`)
    const w = await press(page)
    await expect(says(question(page))).toHaveText(EXAMPLE.post[no].body.detail)
    await expect.poll(() => w.isClosed()).toBe(true)
  })
}

test('the window is closed without a sign-in: said, and the button opens another', async ({ page }) => {
  await asked(page, 'mode=fresh&hold=1')
  const w = await press(page)
  await w.waitForURL(`${PROVIDER}?*`)
  await expect(says(question(page))).toHaveText('Waiting for the sign-in in the other window')
  await shot(page, 'waiting')
  await w.close()
  await expect(says(question(page))).toHaveText('Not signed in yet', { timeout: 8000 })
  await lastClick(await press(page), 'Continue')
  await expect(question(page)).toHaveCount(0)
})

test('a blocked window: said, and the whole page can go instead and comes back where it was', async ({ page }) => {
  await page.addInitScript(() => { window.open = () => null })
  await asked(page, 'mode=fresh')
  await act(question(page)).click()
  await expect(says(question(page))).toHaveText('The browser blocked the window. Leaving this page loses what is not saved.')
  await axe(page)
  await shot(page, 'blocked')
  await question(page).getByTestId('pve-signin-here').click()
  await expect(question(page)).toHaveCount(0)
  await expect(page).toHaveURL(`${LIVE}/c/acme-lab/guests/266?panel=delete`) // the dialog is open again
  await expect.poll(async () => (await fresh(page)).until).not.toBeNull()
})

test('Cancel sends nothing and leaves the dialog as it is', async ({ page }) => {
  await asked(page, 'mode=fresh')
  await question(page).getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByTestId('confirm-input')).toHaveValue('queue2')
  await expect(page.getByTestId('confirm-error')).toHaveText('Sign in again to go on')
  expect(await tried(page)).toEqual(['fresh_signin'])
})

test('acrs: the organisation asks for it', async ({ page }) => {
  await asked(page, 'mode=acrs')
  await expect(question(page)).toContainText(`${WHY} Your organisation asks for a stronger sign-in for this.`)
  await axe(page)
  await shot(page, 'question-acrs')
})

test('a mistake in the settings: the reason in the dialog, and no question', async ({ page }) => {
  await asked(page, 'mode=unusable')
  await expect(page.getByTestId('confirm-error')).toHaveText(EXAMPLE.change_refused.unusable.body.detail)
  await expect(question(page)).toHaveCount(0)
})

test('a waiting network card is thrown away: the question, and the same button sends it', async ({ page }) => {
  await start(page)
  await get(page, `/__mock/ct?vmid=312&wait=${encodeURIComponent('net0:name=eth0,bridge=vmbr0,firewall=1,type=veth')}`)
  await page.goto('/c/acme-lab/guests/312?panel=hw-edit&row=net0')
  const revert = page.getByTestId('side-panel').getByTestId('hw-row-net0').getByTestId('row-revert')
  await revert.click()
  await page.getByTestId('confirm-submit').click()
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await page.getByTestId('confirm-submit').click()
  await expect(revert).toHaveCount(0)
  expect(await tried(page)).toEqual(['fresh_signin', null])
})

test('the cores of a VM ask nothing', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/guests/214?panel=hw-edit&row=processor')
  await page.getByTestId('hw-cores').fill('8')
  await page.getByTestId('hw-save').click()
  await expect(page.getByTestId('pending-chip').first()).toBeVisible()
  expect(await tried(page)).toEqual([])
})

test('a harmless change asks nothing', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/guests/214')
  await (await menuItem(page, 'power', 'power-reboot')).click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('inline-confirm-submit')).toHaveCount(0)
  await expect(question(page)).toHaveCount(0)
})

test('two pages open: a sign-in on one ends the question on the other', async ({ page, context }) => {
  await asked(page, 'mode=fresh')
  const other = await context.newPage()
  const [where, open, send] = DIALOGS['a firewall rule']
  await other.goto(`/c/acme-lab${where}`)
  await open(other)
  await other.getByTestId(send).click()
  await expect(question(other)).toBeVisible()
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await expect(question(other)).toHaveCount(0, { timeout: 4000 })
})

test('the end of the window, opened by hand: it says so', async ({ page }) => {
  await asked(page, 'mode=fresh')
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await page.goto('/c/acme-lab/signed-in/fresh')
  await expect(page.getByRole('heading')).toHaveText('Signed in again')
  await expect(page.getByText('Signed in, you can close this window.')).toBeVisible()
  await axe(page)
  await shot(page, 'window-done')
})

for (const [theme, size] of [['light', null], ['dark', null], ['light', PHONE], ['dark', PHONE]]) {
  test(`the question: ${theme}${size ? ', phone' : ''}, axe, nothing sideways`, async ({ page }) => {
    if (size) await page.setViewportSize(size)
    await setTheme(page, theme)
    await asked(page, 'mode=fresh')
    await expect(question(page)).toBeVisible()
    await axe(page)
    expect(await sideways(page)).toBeLessThanOrEqual(0)
    await shot(page, `question-${theme}${size ? '-phone' : ''}`)
  })
}
