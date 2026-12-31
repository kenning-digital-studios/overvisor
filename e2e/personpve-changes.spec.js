// SPDX-License-Identifier: AGPL-3.0-or-later
// Changes under the person's own Proxmox account: the pve build against the mock API (e2e/mock-personpve.mjs, ?changes=1). The bar on every page of the
// cluster, the question over whatever is open, the small window, and a job that waits. PVE_SHOTS=<directory> also writes the pictures there.
import AxeBuilder from '@axe-core/playwright'
import { test as base } from '@playwright/test'
import { expect, menuItem, rowMenuItem, setTheme } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`
const SHOTS = process.env.PVE_SHOTS
const PHONE = { width: 390, height: 844 }
const JOB = '/c/acme-lab/jobs/0f1e2d3c4b5a6978'

// As in personpve.spec.js, for every page of the context: the sign-in is in a window of its own.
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

const bar = (page) => page.getByTestId('pve-signin-bar')
const question = (page) => page.getByRole('dialog', { name: 'Sign in to Proxmox' })
const act = (at) => at.getByTestId('pve-signin')
const says = (at) => at.getByTestId('pve-signin-says')
const hook = async (page, query) => (await page.request.get(`/__mock/personpve?${query}`)).json()
const writes = async (page) => (await (await page.request.get('/__mock/writes')).json()).filter((w) => !w.path.endsWith('/pve-signin'))
const shot = async (page, name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` }) }
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
const axe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
/** Where the field is on the screen, and how far each region is scrolled. */
const stands = (page, id) => page.getByTestId(id).evaluate((e) => [Math.round(e.getBoundingClientRect().top), ...[...document.querySelectorAll('dialog [data-scroll-region]')].map((r) => r.scrollTop)])
async function start(page, query = 'case=not_signed_in&changes=1', role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await hook(page, query)
}

const PAGES = ['', '/guests', '/guests/214', '/storage', '/network', '/backups', '/nodes', '/nodes/node1', '/ha', '/activity', '/new/vm', '/new/container', '/deploy']
test('the bar is on each kind of page, and gone after the sign-in', async ({ page }) => {
  await start(page)
  for (const path of PAGES) {
    await page.goto(`/c/acme-lab${path}`)
    await expect(bar(page)).toContainText('Changes on acme-lab need your Proxmox sign-in')
  }
  const popup = page.waitForEvent('popup')
  await act(bar(page)).click()
  const w = await popup
  await expect(bar(page)).toHaveCount(0)
  await expect.poll(() => w.isClosed()).toBe(true)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('pve-account')).toContainText('Changes are made with this account.')
  await expect(bar(page)).toHaveCount(0)
})

for (const [name, query, role] of [['a cluster without the setting', 'case=off'], ['slice 1 of the API', 'case=not_signed_in'], ['a viewer', 'case=not_signed_in&changes=1', 'viewer']]) {
  test(`no bar: ${name}`, async ({ page }) => {
    await start(page, query, role)
    const answered = page.waitForResponse(/\/pve-signin$/)
    await page.goto('/c/acme-lab')
    await (await answered).finished()
    await expect(page.getByTestId('balance-panel')).toBeVisible()
    await expect(bar(page)).toHaveCount(0)
  })
}

// kind: [where, open and fill in, the button that sends, the field that must stay, its value]
const DIALOGS = {
  'a guest action': ['/guests/214', async (p) => { await (await menuItem(p, 'power', 'power-reboot')).click() }, 'inline-confirm-submit'],
  hardware: ['/guests/214/hardware', async (p) => {
    await (await rowMenuItem(p, p.getByTestId('hw-table').getByTestId('hw-row-processor'), 'row-menu', 'row-edit')).click()
    await p.getByTestId('hw-cores').fill('8')
  }, 'hw-save', 'hw-cores', '8'],
  'a new VM': ['/new/vm', async (p) => {
    await p.getByTestId('vm-name').fill('lab-win1')
    await p.getByTestId('iso-search').fill('win2025')
    await p.getByTestId('iso-option').first().click()
    await expect(p.getByTestId('create-submit')).not.toHaveAttribute('aria-disabled', 'true')
  }, 'create-submit', 'vm-name', 'lab-win1'],
  'a snapshot': ['/guests/218/snapshots', async (p) => {
    await (await menuItem(p, 'snapshots', 'snap-take')).click()
    await p.getByTestId('snapshot-name').fill('before-upgrade')
  }, 'inline-confirm-submit', 'snapshot-name', 'before-upgrade'],
  'an upload': ['/storage', async (p) => {
    await p.getByTestId('content-upload').click()
    await p.getByTestId('upload-file').setInputFiles({ name: 'tiny-test.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(64 * 1024, 7) })
  }, 'upload-start', 'upload-filename', 'tiny-test.iso'],
  HA: ['/guests/214', async (p) => {
    await (await menuItem(p, 'edit', 'edit-ha')).click()
    await p.getByTestId('vm-ha-section').getByTestId('ha-change').click()
    await p.getByTestId('ha-state-stopped').check()
    await p.getByTestId('ha-confirm').fill('crm1')
  }, 'ha-save', 'ha-confirm', 'crm1'],
  'the firewall': ['/guests/251/firewall', async (p) => {
    await p.getByTestId('fw-add-rule').click()
    await p.getByTestId('fw-f-comment').fill('Monitoring')
    await expect(p.getByTestId('fw-submit')).not.toHaveAttribute('aria-disabled', 'true')
  }, 'fw-submit', 'fw-f-comment', 'Monitoring'],
  'a node reboot': ['/nodes/node1', async (p) => {
    await (await menuItem(p, 'node', 'node-reboot')).click()
    await p.getByTestId('node-power-dialog').getByTestId('confirm-input').fill('node1')
  }, 'confirm-submit', 'confirm-input', 'node1'],
}
for (const [kind, [where, open, send, field, value]] of Object.entries(DIALOGS)) {
  test(`${kind}: the question lies over it, what was typed stays, and nothing is sent by itself`, async ({ page }) => {
    await start(page)
    if (kind === 'the firewall') await page.request.get('/__mock/firewall?guard=ok&vmid=251&contract=1')
    await page.goto(`/c/acme-lab${where}`)
    await open(page)
    const button = page.getByTestId(send)
    await button.scrollIntoViewIfNeeded()
    const place = () => stands(page, field ?? send)
    const stood = await place()
    const slim = Math.round((await bar(page).boundingBox()).height)
    await button.click()
    await expect(question(page)).toBeVisible()
    await expect(act(question(page))).toBeFocused()
    await shot(page, `question-${kind.replaceAll(' ', '-')}`)
    const popup = page.waitForEvent('popup')
    await page.keyboard.press('Enter')
    await popup
    await expect(question(page)).toHaveCount(0)
    if (field) await expect(page.getByTestId(field)).toHaveValue(value)
    await expect(button).toBeFocused()
    const [top, ...regions] = await place()
    expect([stood[0], stood[0] - slim]).toContain(top) // a page at its top moves up by the bar that went, and by nothing else
    expect(regions).toEqual(stood.slice(1))
    const before = (await writes(page)).length
    await button.click()
    await expect.poll(async () => (await writes(page)).length + (await (await page.request.get('/__mock/uploads')).json()).length).toBeGreaterThan(before)
    await expect(question(page)).toHaveCount(0)
  })
}

test('an upload is not sent before the sign-in: the page asks first', async ({ page }) => {
  await start(page)
  const sent = []
  page.on('request', (r) => { if (r.url().includes('/upload')) sent.push(r.url()) })
  const [where, open, send] = DIALOGS['an upload']
  await page.goto(`/c/acme-lab${where}`)
  await open(page)
  await page.getByTestId(send).click()
  await expect(question(page)).toBeVisible()
  await expect(page.getByTestId('upload-error')).toHaveText('Sign in to Proxmox first. Nothing was sent.')
  expect(sent).toEqual([])
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await page.getByTestId(send).click()
  await expect.poll(() => sent.length).toBe(1)
})

test('a console asks too, and connects after the sign-in', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/guests/214')
  await page.getByRole('button', { name: 'Console', exact: true }).click()
  await expect(question(page)).toBeVisible()
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await expect(page.getByTestId('console-status')).toHaveText('Sign in to Proxmox on acme-lab first')
  await page.getByTestId('console-connect').click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
})

test('a console in a window of its own asks there', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/console/node4/214')
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await page.getByTestId('console-connect').click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
})

const reboot = async (page) => {
  await page.goto('/c/acme-lab/guests/214')
  await (await menuItem(page, 'power', 'power-reboot')).click()
  await page.getByTestId('inline-confirm-submit').click()
}

test('Escape closes the question alone; the dialog under it stays', async ({ page }) => {
  await start(page)
  await reboot(page)
  await expect(question(page)).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(question(page)).toHaveCount(0)
  await expect(page.getByTestId('inline-error')).toHaveText('Sign in to Proxmox on acme-lab first')
  await expect(page.getByTestId('inline-confirm-submit')).toBeFocused()
  expect(await writes(page)).toEqual([])
})

test('the window is closed without a sign-in: said, and the button opens another', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&hold=1')
  await reboot(page)
  const first = page.waitForEvent('popup')
  await act(question(page)).click()
  const w = await first
  await w.waitForURL(`${PROVIDER}?*`)
  expect(await w.evaluate(() => window.opener)).toBeNull()
  await expect(says(question(page))).toHaveText('Waiting for the sign-in in the other window')
  await shot(page, 'waiting')
  await w.close()
  await expect(says(question(page))).toHaveText('Not signed in yet', { timeout: 8000 })
  const second = page.waitForEvent('popup')
  await act(question(page)).click()
  await (await second).getByRole('button', { name: 'Continue' }).click()
  await expect(question(page)).toHaveCount(0)
})

test('a sign-in that Proxmox refuses, as with another person: its words in the window and in the question', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&deny=1')
  await reboot(page)
  const popup = page.waitForEvent('popup')
  await act(question(page)).click()
  const w = await popup
  await expect(w.getByRole('heading')).toHaveText('Not signed in to Proxmox')
  await expect(w.getByRole('alert')).toContainText('"authentication failure"')
  await axe(w)
  if (SHOTS) await w.screenshot({ path: `${SHOTS}/window-refused.png` })
  await expect(says(question(page))).toContainText('"authentication failure"')
  await expect(says(question(page))).not.toContainText('Waiting')
  await shot(page, 'refused')
  await expect(w.getByRole('link')).toHaveCount(0)
  const closed = w.waitForEvent('close')
  await w.getByRole('button', { name: 'Close' }).click()
  await closed
})

test('a blocked window: said, and the whole page can go instead and comes back where it was', async ({ page }) => {
  await start(page)
  await page.addInitScript(() => { window.open = () => null })
  await page.goto('/c/acme-lab/guests/214/hardware?x=1')
  await act(bar(page)).click()
  await expect(says(bar(page))).toContainText('The browser blocked the window')
  await axe(page)
  await shot(page, 'blocked')
  await bar(page).getByTestId('pve-signin-here').click()
  await expect(bar(page)).toHaveCount(0)
  await expect(page).toHaveURL(`${LIVE}/c/acme-lab/guests/214/hardware?x=1`)
})

test('an address that is not https is not opened', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&scheme=http')
  await page.goto('/c/acme-lab/ha')
  const popup = page.waitForEvent('popup')
  await act(bar(page)).click()
  await expect.poll(async () => (await popup).isClosed()).toBe(true)
  await expect(says(bar(page))).toContainText('not a plain https address')
})

test('two pages open: a sign-in and a sign-out on one reach the other at once', async ({ page, context }) => {
  await start(page)
  await page.goto('/c/acme-lab')
  const other = await context.newPage()
  await other.goto('/c/acme-lab/guests')
  await expect(bar(other)).toBeVisible()
  await act(bar(page)).click()
  await expect(bar(other)).toHaveCount(0, { timeout: 4000 })
  await expect(page.getByTestId('pve-account-who')).toBeVisible()
  await page.getByTestId('pve-account-act').click()
  await expect(bar(page)).toBeVisible()
  await expect(bar(other)).toBeVisible({ timeout: 4000 })
})

test('the ticket ends while the page is open: the bar comes', async ({ page }) => {
  await start(page, 'case=signed_in_all&changes=1&until=4')
  await page.goto('/c/acme-lab/ha')
  await expect(page.getByTestId('ha-status')).toBeVisible()
  await expect(bar(page)).toBeVisible({ timeout: 8000 })
})

test('what the person\'s account may not do is said in Proxmox\'s words, without the question', async ({ page }) => {
  await start(page, 'case=signed_in_all&changes=1&forbid=1')
  await reboot(page)
  await expect(page.getByTestId('inline-error')).toHaveText('Your Proxmox account may not do this: Permission check failed (/vms/120, VM.PowerMgmt)')
  await expect(question(page)).toHaveCount(0)
})

test('the end of the window, opened by hand: it cannot close itself and says so', async ({ page }) => {
  await start(page, 'case=signed_in_all&changes=1')
  await page.goto('/__mock/writes') // a second entry in the history: a browser may close a tab that has only one
  await page.goto('/c/acme-lab/signed-in')
  await expect(page.getByText('Signed in, you can close this window.')).toBeVisible()
  await axe(page)
  await shot(page, 'signed-in-window')
  await page.getByRole('link', { name: 'Open acme-lab' }).click()
  await expect(page.getByTestId('cluster-view')).toBeVisible()
})

test('a job that waits: neutral, with the button when it is one\'s own, and it goes on after the sign-in', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&job=mine')
  await page.goto(JOB)
  await expect(page.getByTestId('job-status')).toHaveText('Waiting')
  await expect(page.locator('[data-step=configure]')).toContainText('Waits until admin@acme.example signs in to Proxmox')
  await axe(page)
  await shot(page, 'job-waiting')
  await page.getByTestId('task-tray').click()
  const row = page.getByTestId('job-row')
  await expect(row.getByTestId('task-result')).toHaveText('Waiting')
  await expect(act(row)).toBeVisible()
  await shot(page, 'job-waiting-tray')
  await page.keyboard.press('Escape')
  await act(page.getByTestId('job-page')).click()
  await expect(page.getByTestId('job-status')).toHaveText('Done', { timeout: 8000 })
  await expect(page.getByTestId('job-signin')).toHaveCount(0)
})

test('another person\'s waiting job has no button', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&job=other')
  await page.goto(JOB)
  await expect(page.getByTestId('job-status')).toHaveText('Waiting')
  await expect(page.getByTestId('job-signin')).toHaveCount(0)
})

test('a waiting job can be stopped without a sign-in', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&job=mine')
  await page.goto(JOB)
  await page.getByTestId('job-stop').click()
  await expect(page.getByTestId('job-status')).toHaveText('Stopped')
  await expect(page.getByTestId('job-signin')).toHaveCount(0)
  await expect(question(page)).toHaveCount(0)
})

for (const [theme, size] of [['light', null], ['dark', null], ['light', PHONE], ['dark', PHONE]]) {
  test(`bar and question: ${theme}${size ? ', phone' : ''}, axe, nothing sideways`, async ({ page }) => {
    if (size) await page.setViewportSize(size)
    await setTheme(page, theme)
    await start(page)
    const name = `${theme}${size ? '-phone' : ''}`
    await page.goto('/c/acme-lab')
    await expect(bar(page)).toBeVisible()
    await expect(page.getByTestId('pve-account')).toBeVisible()
    await axe(page)
    expect(await sideways(page)).toBeLessThanOrEqual(0)
    await shot(page, `bar-${name}`)
    const [where, open, send, field, value] = DIALOGS['an upload']
    await page.goto(`/c/acme-lab${where}`)
    await open(page)
    await page.getByTestId(send).click()
    await expect(question(page)).toBeVisible()
    await axe(page)
    expect(await sideways(page)).toBeLessThanOrEqual(0)
    await shot(page, `question-${name}`)
    await act(question(page)).click()
    await expect(question(page)).toHaveCount(0)
    await expect(page.getByTestId(field)).toHaveValue(value)
  })
}
