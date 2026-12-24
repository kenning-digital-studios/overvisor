// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 review fixes (S1, L1, L2) against the mock API (e2e/mock-ops01.mjs: its
// websocket is a small VNC server; GET /__mock/vnc/drop cuts its connections).
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page, extra = '') => page.goto(`/__mock/session?role=admin&task_ms=1200${extra}`)
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')

async function openPanel(page, path) {
  await page.goto(path)
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
}

test('S1: the VM stops with the panel open: the panel stays, focus goes to Connect again, the Console button still closes it', async ({ page }) => {
  test.setTimeout(90_000)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  const res = await page.request.post('/api/v1/vms/node4/266/power', { headers: { 'X-Overvisor-Intent': '1' }, data: { action: 'stop', confirm: 'queue2' } })
  expect(res.status()).toBeLessThan(300)
  await page.request.get('/__mock/vnc/drop')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 10_000 })
  // noVNC removed the screen that had focus: focus is on Connect again, next to the reason
  await expect(page.getByTestId('console-connect')).toBeFocused()
  // the page learns the VM stopped: Console says why it cannot open, the panel stays and Connect again is gated
  // R2 (re-review): with the panel open the Console button is not dimmed; the page has learned the stop when the bar
  // shows Console's reason, which is the button's description
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  await expect(page.getByTestId('action-console')).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('action-console')).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  await expect(page.getByTestId('console')).toHaveCount(1)
  await expect(page.getByTestId('console-status')).toHaveText('The connection to the console was lost.')
  await expect(page.getByTestId('console-connect')).toHaveAttribute('aria-disabled', 'true')
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
  // the Console button still toggles the open panel off, and focus returns to it (keyboard here; a plain mouse click is
  // in e2e/ui07-fix2.spec.js)
  await consoleButton(page).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  await expect(consoleButton(page)).toBeFocused()
  // and a mouse click does not open it again while the VM is stopped
  await consoleButton(page).click({ force: true })
  await expect(page.getByTestId('console')).toHaveCount(0)
})

test('L1: Pop out blocked by the browser keeps the panel connected and says so inline', async ({ page }) => {
  await page.addInitScript(() => { window.open = () => null })
  await signIn(page)
  await openPanel(page, '/guests/214')
  await page.getByTestId('console-popout').click()
  await expect(page.getByTestId('console-popout-blocked')).toContainText('The browser blocked the pop-out window.')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected')
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
})

test('L2: pop-out opened by URL: Disconnect shows the closing state at once, a second click does nothing', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab/console/node4/214')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  const before = await page.evaluate(() => history.length)
  // two clicks in the same task, on the element captured first; the state is read before the 150 ms fallback
  const seen = await page.evaluate(async () => {
    const btn = /** @type {HTMLElement} */ (document.querySelector('[data-testid="console-disconnect"]'))
    btn.click()
    btn.click()
    await new Promise((r) => requestAnimationFrame(r))  // React renders the click's update; well inside the 150 ms
    const box = /** @type {HTMLElement} */ (document.querySelector('[data-testid="console"]'))
    return { state: box.dataset.state, status: document.querySelector('[data-testid="console-status"]')?.textContent,
      disconnect: !!document.querySelector('[data-testid="console-disconnect"]'), connect: !!document.querySelector('[data-testid="console-connect"]') }
  })
  expect(seen).toEqual({ state: 'closing', status: 'Closing the console…', disconnect: false, connect: false })
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
  expect(await page.evaluate(() => history.length)).toBe(before)  // replaced once, not pushed
})
