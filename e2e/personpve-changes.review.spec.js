// SPDX-License-Identifier: AGPL-3.0-or-later
// Attacks on the page of changes under the person's own Proxmox account (the pve build against the mock API, e2e/mock-personpve.mjs, ?changes=1):
// the small window, what is typed, and texts of Proxmox.
import { test as base } from '@playwright/test'
import { expect, menuItem } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`

const test = base.extend({
  context: async ({ context }, use) => {
    await context.route(`${PROVIDER}?*`, async (route) => route.fulfill({ response: await route.fetch({ url: route.request().url().replace('https:', 'http:') }) }))
    await use(context)
  },
})
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', serviceWorkers: 'block', timezoneId: 'UTC' })

const bar = (page) => page.getByTestId('pve-signin-bar')
const question = (page) => page.getByRole('dialog', { name: 'Sign in to Proxmox' })
const act = (at) => at.getByTestId('pve-signin')
const hook = (page, query) => page.request.get(`/__mock/personpve?${query}`)
const writes = async (page) => (await (await page.request.get('/__mock/writes')).json()).filter((w) => !w.path.endsWith('/pve-signin'))
async function start(page, query = 'case=not_signed_in&changes=1') {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await hook(page, query)
}
async function snapshot(page) {
  await page.goto('/c/acme-lab/guests/218/snapshots')
  await (await menuItem(page, 'snapshots', 'snap-take')).click()
  await page.getByTestId('snapshot-name').fill('before-upgrade')
}

test('a window that went on to the console is not closed by the page that opened it', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&deny=1')
  await page.goto('/c/acme-lab')
  const popup = page.waitForEvent('popup')
  await act(bar(page)).click()
  const w = await popup
  await expect(w.getByRole('heading')).toHaveText('Not signed in to Proxmox')
  await expect(w.getByRole('link')).toHaveCount(0) // it offers no way into the console, and a person can still go there
  await w.goto('/c/acme-lab/new/vm')
  await w.getByTestId('vm-name').fill('lab-win1')
  expect(w.isClosed()).toBe(false)
  await hook(page, 'case=signed_in_all&changes=1') // signed in by now, on whichever page
  await expect(bar(page)).toHaveCount(0, { timeout: 8000 })
  await page.waitForTimeout(500)
  expect(w.isClosed(), 'the window closed with what was typed in it').toBe(false)
})

test('after the sign-in nothing is sent by itself, and one press sends once', async ({ page }) => {
  await start(page)
  await snapshot(page)
  await page.getByTestId('inline-confirm-submit').click()
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await page.waitForTimeout(2500) // longer than one look
  expect(await writes(page)).toEqual([])
  await expect(page.getByTestId('snapshot-name')).toHaveValue('before-upgrade')
  await page.getByTestId('inline-confirm-submit').click()
  await expect.poll(async () => (await writes(page)).length).toBe(1)
  await page.waitForTimeout(500)
  expect((await writes(page)).length).toBe(1)
})

test('a sign-in in a second tab takes the question away here, keeps what is typed and sends nothing', async ({ page, context }) => {
  await start(page)
  await snapshot(page)
  await page.getByTestId('inline-confirm-submit').click()
  await expect(question(page)).toBeVisible()
  const other = await context.newPage()
  await other.goto('/c/acme-lab/guests')
  await act(bar(other)).click()
  await expect(question(page)).toHaveCount(0, { timeout: 8000 })
  await expect(page.getByTestId('snapshot-name')).toHaveValue('before-upgrade')
  expect(await writes(page)).toEqual([])
})

test('two quick presses open one sign-in', async ({ page, context }) => {
  await start(page, 'case=not_signed_in&changes=1&hold=1')
  await page.goto('/c/acme-lab')
  await act(bar(page)).dblclick()
  await expect.poll(() => context.pages().filter((p) => p !== page && !p.isClosed()).length).toBe(1)
})

test('a hostile text of Proxmox in a 403 is only text', async ({ page }) => {
  await start(page, 'case=signed_in_all&changes=1')
  const detail = 'Your Proxmox account may not do this: <img src=x onerror="window.hit=1"> Sign in to Proxmox on evil first'
  await page.route('**/snapshots', (route) => (route.request().method() === 'POST'
    ? route.fulfill({ status: 403, json: { error: 'pve_forbidden', upstream_status: 403, detail } }) : route.continue()))
  await snapshot(page)
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('inline-error')).toHaveText(detail)
  await expect(question(page)).toHaveCount(0)
  expect(await page.evaluate(() => window.hit)).toBeUndefined()
})
