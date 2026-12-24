// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07: Disconnect closes the console, panel or pop-out window, instead of leaving a
// blank box. The pve build against the mock API (e2e/mock-api.mjs + e2e/mock-ops01.mjs, whose websocket is a small
// VNC server; GET /__mock/vnc/drop cuts its connections, as a lost network would).
// SCREENSHOTS=1 also writes docs/screenshots/ui07-*-{light,dark}.png.
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page) => page.goto('/__mock/session?role=admin&task_ms=1200')
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')
const vnc = async (page) => (await page.request.get('/__mock/vnc')).json()

/** Opens the console panel on VM 214 and waits until it is connected; returns the page's websockets (and closes). */
async function openConsole(page) {
  const sockets = []
  page.on('websocket', (ws) => { const s = { url: ws.url(), closed: false }; sockets.push(s); ws.on('close', () => { s.closed = true }) })
  await page.goto('/guests/214')
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  return sockets
}

test('inline Disconnect closes the panel, ends the websocket, and focus returns to the Console button', async ({ page }) => {
  await signIn(page)
  const sockets = await openConsole(page)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
  await page.getByTestId('console-disconnect').click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(page.getByRole('region', { name: 'Console' })).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  await expect(consoleButton(page)).toBeFocused()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
  await expect.poll(() => sockets.map((s) => s.closed)).toEqual([true])
})

test('closing the panel with the Console button while connected disconnects cleanly', async ({ page }) => {
  await signIn(page)
  const sockets = await openConsole(page)
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => sockets.map((s) => s.closed)).toEqual([true])
})

test('pop-out: Pop out closes the inline panel; Disconnect in the window closes the window', async ({ page }) => {
  await signIn(page)
  const sockets = await openConsole(page)
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.getByTestId('console-popout').click()])
  // the inline panel is gone (not left blank with Connect), its websocket ended, focus back on the Console button
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  await expect(consoleButton(page)).toBeFocused()
  await expect.poll(() => sockets.map((s) => s.closed)).toEqual([true])

  await expect(popup).toHaveURL(/\/c\/acme-lab\/console\/node4\/214$/)
  await expect(popup.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  const closed = popup.waitForEvent('close')
  // The click closes its own window, sometimes before click() returns; `closed` below is what is tested.
  await popup.getByTestId('console-disconnect').click().catch((e) => { if (!/has been closed/.test(e.message)) throw e })
  await closed
  expect(popup.isClosed()).toBe(true)
  // the opener stays where it was
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
})

for (const [what, path] of [['the old path', '/console/node4/214'], ['the cluster path', '/c/acme-lab/console/node4/214']]) {
  test(`pop-out opened directly by URL (${what}): Disconnect goes to the VM page of the same cluster`, async ({ page }) => {
    await signIn(page)
    await page.goto(path)
    await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
    await page.getByTestId('console-disconnect').click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
    await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
    expect(page.isClosed()).toBe(false)
    await expect(page.getByTestId('console')).toHaveCount(0)
  })
}

test('a lost connection keeps the panel open with its reason and Connect again', async ({ page }) => {
  await signIn(page)
  await openConsole(page)
  await page.request.get('/__mock/vnc/drop')
  const box = page.getByTestId('console')
  await expect(box).toHaveAttribute('data-state', 'closed', { timeout: 10_000 })
  await expect(page.getByTestId('console-status')).toHaveText('The connection to the console was lost.')
  await expect(page.getByTestId('console-connect')).toHaveText('Connect again')
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
  // Connect again works and asks for a new ticket
  await page.getByTestId('console-connect').click()
  await expect(box).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  expect((await vnc(page)).connections).toBe(2)
})

test('a lost connection in the pop-out window keeps the window with its reason', async ({ page }) => {
  await signIn(page)
  await page.goto('/console/node4/214')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.request.get('/__mock/vnc/drop')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 10_000 })
  await expect(page.getByTestId('console-status')).toHaveText('The connection to the console was lost.')
  await expect(page).toHaveURL(/\/console\/node4\/214$/)
})

test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  for (const scheme of ['light', 'dark']) {
    test(`UI-07 ${scheme}`, async ({ page }) => {
      await setTheme(page, scheme)
      await signIn(page)
      await openConsole(page)
      // after Disconnect: the panel is closed, focus on the Console button
      await page.getByTestId('console-disconnect').click()
      await expect(page.getByTestId('console')).toHaveCount(0)
      await expect(consoleButton(page)).toBeFocused()
      await page.screenshot({ path: `docs/screenshots/ui07-after-disconnect-${scheme}.png` })
      // a lost connection: the panel stays, with the reason and Connect again
      await consoleButton(page).click()
      await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
      await page.request.get('/__mock/vnc/drop')
      await expect(page.getByTestId('console-status')).toHaveText('The connection to the console was lost.')
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `docs/screenshots/ui07-connection-lost-${scheme}.png` })
    })
  }
})
