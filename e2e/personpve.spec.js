// SPDX-License-Identifier: AGPL-3.0-or-later
// The card "Proxmox account" of the cluster page: the pve build against the mock API (e2e/mock-personpve.mjs). One session per test.
// PVE_SHOTS=<directory> also writes the pictures there.
import AxeBuilder from '@axe-core/playwright'
import { test as base } from '@playwright/test'
import { expect, setTheme } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`
const SHOTS = process.env.PVE_SHOTS
const PHONE = { width: 390, height: 844 }

// As e2e/helpers.js, but for one address more: the provider's page, which is https as the console demands. It is answered here from the mock's own page.
const test = base.extend({
  page: async ({ page }, use) => {
    const foreign = []
    page.on('request', (req) => { const u = req.url(); if (!u.startsWith(`${LIVE}/`) && !u.startsWith(`${PROVIDER}?`) && !/^(?:data|blob):/.test(u)) foreign.push(u) })
    await page.route(`${PROVIDER}?*`, async (route) => route.fulfill({ response: await route.fetch({ url: route.request().url().replace('https:', 'http:') }) }))
    await use(page)
    expect(foreign, 'requests to other hosts').toEqual([])
  },
})
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', serviceWorkers: 'block', timezoneId: 'UTC' })

const acc = (page) => page.getByTestId('pve-account')
const act = (page) => page.getByTestId('pve-account-act')
const chip = (page) => acc(page).getByRole('status').getByTestId('fw-chip')
const hook = (page, query) => page.request.get(`/__mock/personpve?${query}`)
const writes = async (page) => (await (await page.request.get('/__mock/writes')).json())
const shot = async (page, name) => { if (SHOTS) { await acc(page).scrollIntoViewIfNeeded(); await page.screenshot({ path: `${SHOTS}/${name}.png` }) } }
const axe = async (page) => expect((await new AxeBuilder({ page }).include('[data-testid=pve-account]').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].html}`)).toEqual([])
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)

async function open(page, query, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, query)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('cluster-view')).toBeVisible()
}

for (const name of ['off', 'older']) {
  test(`no card (${name})`, async ({ page }) => {
    const answered = page.waitForResponse(/\/pve-signin$/)
    await open(page, `case=${name}`)
    await (await answered).finished()
    await expect(page.getByTestId('balance-panel')).toBeVisible()
    await expect(acc(page)).toHaveCount(0)
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` })
  })
}

const STATES = {
  not_signed_in: async (page) => { await expect(chip(page)).toHaveText('Not signed in'); await expect(act(page)).toHaveText('Sign in to Proxmox') },
  signed_in_all: async (page) => { await expect(acc(page).getByText('Full', { exact: true })).toHaveCount(9); await expect(acc(page)).not.toContainText('Missing') },
  signed_in_some: async (page) => {
    await expect(page.getByTestId('pve-account-who')).toHaveText(/^Signed in as admin@acme\.example@entra until \d\d:\d\d$/)
    const row = (name) => acc(page).getByRole('row').filter({ hasText: name })
    await expect(row('/vms')).toContainText('Partly')
    await expect(row('/vms')).toContainText('Missing: VM.Allocate, VM.Clone, VM.Migrate')
    await expect(row('/storage/local')).toContainText('Full')
    await expect(row('Mapped devices')).toContainText('None')
    await expect(act(page)).toHaveText('Sign out of Proxmox')
  },
  signed_in_none: async (page) => { await expect(acc(page).getByText('None', { exact: true })).toHaveCount(9) },
  problem_sign_in: async (page) => { await expect(page.getByTestId('pve-account-problem')).toContainText('"authentication failure"'); await expect(act(page)).toHaveText('Sign in to Proxmox') },
  problem_rights: async (page) => { await expect(page.getByTestId('pve-account-problem')).toContainText('could not be read'); await expect(chip(page)).toHaveText('Signed in'); await expect(page.getByTestId('pve-account-rights')).toHaveCount(0) },
  failed: async (page) => { await expect(chip(page)).toHaveText('Unknown'); await expect(page.getByTestId('pve-account-unread')).toHaveText('Could not be read: Proxmox answered with an error'); await expect(act(page)).toHaveCount(0) },
  garbled: async (page) => { await expect(page.getByTestId('pve-account-unread')).toHaveText('Could not be read: Unexpected answer from overvisor-api') },
  hostile: async (page) => {
    await expect(acc(page)).toContainText('<img src=x onerror="window.hit=1"> gnp.exe')
    expect(await acc(page).textContent()).not.toContain('\u202E')
    expect(await acc(page).locator('img').count()).toBe(0)
    expect(await page.evaluate(() => window.hit)).toBeUndefined()
    await expect(acc(page).getByRole('row').nth(2)).toContainText('Unknown')
  },
}
for (const [name, seen] of Object.entries(STATES)) {
  test(`${name}: light, dark and phone, axe, nothing sideways`, async ({ page }) => {
    for (const [theme, size] of [['light', null], ['dark', null], ['light', PHONE], ['dark', PHONE]]) {
      if (size) await page.setViewportSize(size)
      await setTheme(page, theme)
      await open(page, `case=${name}`)
      await seen(page)
      await axe(page)
      expect(await sideways(page)).toBeLessThanOrEqual(0)
      expect(await acc(page).evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0)
      await shot(page, `${name}-${theme}${size ? '-phone' : ''}`)
    }
  })
}

test('sign in with the keyboard: to the provider, back to this page with the card in sight; then sign out', async ({ page }) => {
  await page.setViewportSize(PHONE) // where the card is far below the fold
  await open(page, 'case=not_signed_in')
  await act(page).focus()
  const there = page.waitForRequest((r) => r.url().startsWith(PROVIDER) && r.isNavigationRequest())
  await page.keyboard.press('Enter')
  await there
  await expect(chip(page)).toHaveText('Signed in')
  await expect(page).toHaveURL(`${LIVE}/c/acme-lab`)
  await expect(acc(page)).toBeFocused()
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/came-back-phone.png` })
  const heading = acc(page).getByRole('heading')
  await expect.poll(() => heading.evaluate((h) => { const b = h.getBoundingClientRect(); return h.contains(document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2)) })).toBe(true) // not under the page's header
  await page.keyboard.press('Tab')
  await expect(act(page)).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(chip(page)).toHaveText('Not signed in')
  await expect(act(page)).toBeFocused() // the same button, for the way back in
  await expect(page.getByTestId('pve-account-rights')).toHaveCount(0)
  expect(await writes(page)).toEqual([
    { method: 'POST', path: '/api/v1/clusters/acme-lab/pve-signin', body: { back: '/c/acme-lab' } },
    { method: 'DELETE', path: '/api/v1/clusters/acme-lab/pve-signin' },
  ])
})

test('a sign-in that Proxmox refuses comes back with its words', async ({ page }) => {
  await open(page, 'case=not_signed_in&deny=1')
  await act(page).click()
  await expect(page.getByTestId('pve-account-problem')).toContainText('Proxmox refused the sign-in: "authentication failure"')
  await expect(chip(page)).toHaveText('Not signed in')
})

test('a viewer signs in too', async ({ page }) => {
  await page.goto('/__mock/session?role=admin')
  await page.request.get('/__mock/access?roles=acme-lab:viewer')
  await hook(page, 'case=not_signed_in')
  await page.goto('/c/acme-lab')
  await act(page).click()
  await expect(chip(page)).toHaveText('Signed in')
})

test('an address that is not https is not opened, and a refusal is said', async ({ page }) => {
  await open(page, 'case=not_signed_in&scheme=http')
  await act(page).click()
  await expect(page.getByRole('alert')).toHaveText('The address of the sign-in provider is not a plain https address, so it was not opened')
  await expect(page).toHaveURL(`${LIVE}/c/acme-lab`)
  await expect(act(page)).toHaveText('Sign in to Proxmox')
  await axe(page)
  await shot(page, 'not-https')
  const why = 'The realm entra uses another sign-in provider than Overvisor'
  await hook(page, `refuse=${why}`)
  await act(page).click()
  await expect(page.getByRole('alert')).toHaveText(why)
  await shot(page, 'refused')
})

test('two presses begin one sign-in', async ({ page }) => {
  await open(page, 'case=not_signed_in&scheme=http')
  let go
  const held = new Promise((r) => { go = r })
  await page.route('**/pve-signin', async (route) => { if (route.request().method() === 'POST') await held; await route.continue() })
  await act(page).click()
  await expect(act(page)).toHaveText('Signing in…')
  await act(page).click({ force: true })
  go()
  await expect(page.getByRole('alert')).toBeVisible()
  expect(await writes(page)).toHaveLength(1)
})

test('a slow answer holds nothing back, and the card moves nothing when it comes', async ({ page }) => {
  await open(page, 'case=signed_in_some&wait=2500')
  await expect(page.getByTestId('cluster-node-row')).toHaveCount(5)
  await expect(page.getByTestId('balance-panel')).toBeVisible()
  await expect(page.getByTestId('held-row').first()).toBeVisible()
  await expect(acc(page)).toHaveCount(0)
  const places = () => page.evaluate(() => ['cluster-aggregates', 'cluster-charts', 'cluster-nodes', 'held-panel', 'balance-panel'].map((t) => { const b = document.querySelector(`[data-testid=${t}]`).getBoundingClientRect(); return [t, b.x, b.y, b.width, b.height] }))
  const before = await places()
  await expect(acc(page)).toBeVisible()
  expect(await places()).toEqual(before)
})

test('the end passes while the page is open: not signed in, without the rights, also when the API does not answer', async ({ page }) => {
  await open(page, 'case=signed_in_some&until=5')
  await expect(chip(page)).toHaveText('Signed in')
  await page.route('**/pve-signin', (route) => route.abort())
  await expect(chip(page)).toHaveText('Not signed in', { timeout: 9000 })
  await expect(page.getByTestId('pve-account-rights')).toHaveCount(0)
  await expect(act(page)).toHaveText('Sign in to Proxmox')
  await expect(page.getByTestId('pve-account-unread')).toHaveText('Could not be read: Cannot reach overvisor-api')
  await shot(page, 'ended-no-answer')
})
