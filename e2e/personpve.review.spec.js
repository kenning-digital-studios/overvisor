// SPDX-License-Identifier: AGPL-3.0-or-later
// Attacks on the card "Proxmox account" (the pve build against the mock API, e2e/mock-personpve.mjs): what the browser keeps of a sign-in, where a
// button may lead, and what a person sees after another answer.
import { test as base } from '@playwright/test'
import { expect } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`

const test = base.extend({
  page: async ({ page }, use) => {
    await page.route(`${PROVIDER}?*`, async (route) => route.fulfill({ response: await route.fetch({ url: route.request().url().replace('https:', 'http:') }) }))
    await use(page)
  },
})
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', serviceWorkers: 'block', timezoneId: 'UTC' })

const act = (page) => page.getByTestId('pve-account-act')
const hook = (page, query) => page.request.get(`/__mock/personpve?${query}`)
async function open(page, query) {
  await page.goto('/__mock/session?role=admin')
  await hook(page, query)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('pve-account')).toBeVisible()
}

test('after the sign-in neither state nor code is in the address, the history, the storage or the page', async ({ page }) => {
  let state = null
  page.on('request', (r) => { const u = new URL(r.url()); if (u.pathname.endsWith('/pve-signin/callback')) state = u.searchParams.get('state') })
  await open(page, 'case=not_signed_in')
  await act(page).click()
  await expect(act(page)).toHaveText('Sign out of Proxmox')
  expect(state).toBeTruthy()
  const seen = await page.evaluate(async () => JSON.stringify([location.href, document.referrer, history.state, { ...localStorage }, { ...sessionStorage }, document.cookie,
    performance.getEntries().map((e) => e.name), document.documentElement.outerHTML]))
  expect(seen).not.toContain(state)
  expect(seen).not.toContain('code=example')
  await page.goBack()
  expect(page.url()).not.toContain('callback')
})

for (const go of ['javascript:window.hit=1', 'http://evil.example/', 'data:text/html,x', '//evil.example/', 'https://a:b@evil.example/', null]) {
  test(`the button does not go to ${go}`, async ({ page }) => {
    await open(page, 'case=not_signed_in')
    await page.route('**/pve-signin', (route) => (route.request().method() === 'POST' ? route.fulfill({ json: { go } }) : route.fallback()))
    await act(page).click()
    await expect(page.getByTestId('pve-account-error')).toContainText('not a plain https address')
    expect(page.url()).toBe(`${LIVE}/c/acme-lab`)
    expect(await page.evaluate(() => window.hit)).toBeUndefined()
  })
}

test('a sign-out that is refused is said, and the card does not claim to be signed out', async ({ page }) => {
  await open(page, 'case=signed_in_all&refuse=Too many sign-ins')
  await act(page).click()
  await expect(page.getByTestId('pve-account-error')).toContainText('Too many sign-ins')
  await expect(act(page)).toHaveText('Sign out of Proxmox')
})

test('a cluster page whose card never gets its answer works', async ({ page }) => {
  await page.goto('/__mock/session?role=admin')
  await page.route('**/pve-signin', () => {})
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('cluster-node-row')).toHaveCount(5)
  await expect(page.getByTestId('balance-panel')).toBeVisible()
  await expect(page.getByTestId('pve-account')).toHaveCount(0)
})
