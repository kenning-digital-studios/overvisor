// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 review. Checks the close paths from the server's side: every
// console WebSocket is answered by a fake VNC server here (context.routeWebSocket), so the test counts opens and
// closes as the API would see them, in the VM page and in the pop-out window, for acme-lab and for the second cluster.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page, extra = '') => page.goto(`/__mock/session?role=admin&task_ms=1200${extra}`)
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')

/**
 * A fake VNC server behind every console websocket of the context (RFB 3.8, security None, as the mock's).
 * Returns a log: opened, closed (by the page or the server), and the live routes so a test can close them with a code.
 */
async function fakeVnc(context) {
  const log = { opened: 0, closed: 0, urls: [], live: new Set() }
  await context.routeWebSocket(/\/console\/ws/, (ws) => {
    log.opened += 1
    log.urls.push(ws.url())
    log.live.add(ws)
    let ended = false
    const end = () => { if (!ended) { ended = true; log.closed += 1; log.live.delete(ws) } }
    ws.onClose(async (code, reason) => { end(); await ws.close({ code, reason }).catch(() => {}) })
    let phase = 0
    let buf = Buffer.alloc(0)
    ws.send(Buffer.from('RFB 003.008\n'))
    ws.onMessage((m) => {
      buf = Buffer.concat([buf, Buffer.from(m)])
      for (;;) {
        if (phase === 0) { if (buf.length < 12) return; buf = buf.subarray(12); phase = 1; ws.send(Buffer.from([1, 1])); continue }
        if (phase === 1) { if (buf.length < 1) return; buf = buf.subarray(1); phase = 2; ws.send(Buffer.from([0, 0, 0, 0])); continue }
        if (phase === 2) {
          if (buf.length < 1) return
          buf = buf.subarray(1); phase = 3
          const name = Buffer.from('fake')
          const init = Buffer.alloc(24)
          init.writeUInt16BE(64, 0); init.writeUInt16BE(48, 2)
          Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(init, 4)
          init.writeUInt32BE(name.length, 20)
          ws.send(Buffer.concat([init, name]))
          continue
        }
        buf = Buffer.alloc(0)
        return
      }
    })
  })
  // Playwright's routed WebSocket is `class WebSocket extends WebSocketMock`: its methods sit one prototype up, and
  // noVNC's attach() only looks at the instance and its direct prototype ("Raw channel missing property: send"). Test
  // harness only: copy them down so noVNC accepts the routed socket.
  await context.addInitScript(() => {
    const P = globalThis.WebSocket.prototype
    for (let q = Object.getPrototypeOf(P); q && q !== EventTarget.prototype && q !== Object.prototype; q = Object.getPrototypeOf(q)) {
      for (const k of Object.getOwnPropertyNames(q)) if (k !== 'constructor' && !Object.prototype.hasOwnProperty.call(P, k)) Object.defineProperty(P, k, Object.getOwnPropertyDescriptor(q, k))
    }
  })
  log.closeAll = async (code, reason = '') => {
    for (const w of [...log.live]) { log.live.delete(w); log.closed += 1; await w.close({ code, reason }).catch(() => {}) }
  }
  return log
}

async function openPanel(page, path = '/guests/214') {
  await page.goto(path)
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
}

// ---------- 1. every close path ends the websocket (server's view) ----------

test.describe('1. no leaked websocket', () => {
  test('inline Disconnect', async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await page.getByTestId('console-disconnect').click()
    await expect(page.getByTestId('console')).toHaveCount(0)
    await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  })
  test('Console button toggled off', async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await consoleButton(page).click()
    await expect(page.getByTestId('console')).toHaveCount(0)
    await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  })
  test('Pop out: the inline socket ends, the popup opens one; closing the popup window ends it', async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    const [popup] = await Promise.all([page.waitForEvent('popup'), page.getByTestId('console-popout').click()])
    await expect(popup.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
    await expect.poll(() => [log.opened, log.closed]).toEqual([2, 1])
    await popup.close({ runBeforeUnload: true })
    await expect.poll(() => [log.opened, log.closed], { timeout: 5000 }).toEqual([2, 2])
  })
  test('navigating away inside the app (tab link, then the Guests nav)', async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    // a tab keeps the VM page mounted: the console stays connected
    await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').click()
    await expect(page).toHaveURL(/\/guests\/214\/hardware$/)
    const kept = await page.getByTestId('console').count()
    // leaving the VM page unmounts it
    await page.evaluate(() => { history.pushState({}, '', '/c/acme-lab/guests'); dispatchEvent(new PopStateEvent('popstate')) })
    await expect(page.getByTestId('console')).toHaveCount(0)
    await expect.poll(() => log.opened - log.closed).toBe(0)
    test.info().annotations.push({ type: 'note', description: `console kept across the tab change: ${kept}` })
  })
  test('closing the panel while still Connecting… opens no socket afterwards', async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    let release
    const gate = new Promise((r) => { release = r })
    await page.route('**/vms/node4/214/console', async (route) => { await gate; await route.continue() })
    await page.goto('/guests/214')
    await consoleButton(page).click()
    await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connecting')
    await consoleButton(page).click()
    await expect(page.getByTestId('console')).toHaveCount(0)
    release()
    await page.waitForTimeout(1000)
    expect([log.opened, log.closed]).toEqual([0, 0])
  })
})

// ---------- 2. focus and page state after an inline Disconnect ----------

test('2. Disconnect on the Hardware tab: URL, tab and scroll unchanged; focus on Console; keyboard only', async ({ page, context }) => {
  await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214/hardware')
  const url = page.url()
  await page.getByTestId('console-disconnect').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toBeFocused()
  expect(page.url()).toBe(url)
  await expect(page.getByTestId('vm-tabs').locator('[data-tab="hardware"]')).toHaveAttribute('aria-current', 'page')
  // Enter on the focused Console button opens it again
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
})

test('2b. narrow bar (Console in More): Disconnect puts focus on More', async ({ page, context }) => {
  await fakeVnc(context)
  await page.setViewportSize({ width: 300, height: 900 })
  await signIn(page)
  await page.goto('/guests/214')
  const inBar = await consoleButton(page).evaluate((b) => b.getClientRects().length > 0).catch(() => false)
  test.skip(inBar, 'the bar did not collapse Console at this width')
  await page.getByTestId('menu-more').click()
  await page.getByTestId('more-console').click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.getByTestId('console-disconnect').click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(page.getByTestId('menu-more')).toBeFocused()
})

// ---------- 3. pop-out by URL in the second cluster ----------

test('3. lab2: pop-out opened by URL falls back to /c/lab2/guests/201 and the socket ends', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await page.route('**/api/v1/clusters/lab2/vms/lab-a/201/console', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ port: 5901, ticket: 'x', expires_in: 30 }) }))
  await page.goto('/c/lab2/console/lab-a/201')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  expect(log.urls[0]).toContain('/clusters/lab2/vms/lab-a/201/console/ws')
  await page.getByTestId('console-disconnect').click()
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('runner1')
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
})

test('3b. pop-out by URL: Back after the fallback does not reopen the console (replace)', async ({ page, context }) => {
  await fakeVnc(context)
  await signIn(page)
  await page.goto('/c/acme-lab/guests')
  await page.goto('/c/acme-lab/console/node4/214')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.getByTestId('console-disconnect').click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
  await page.goBack()
  await expect(page).not.toHaveURL(/\/console\//)
})

// ---------- 4. connections that end on their own keep the panel / window ----------

for (const [code, text] of [
  [4000, 'Closed after 30 minutes without keyboard or mouse input.'],
  [1008, 'The console was refused (the ticket expired, or you are not allowed). Connect again.'],
  [1000, 'Proxmox ended the console. Connect again.'],  // review L3: the text no longer guesses the cause
]) {
  test(`4. server closes with ${code}: panel stays with its reason and Connect again; pop-out window stays too`, async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await log.closeAll(code)
    await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 5000 })
    await expect(page.getByTestId('console-status')).toHaveText(text)
    await expect(page.getByTestId('console-connect')).toHaveText('Connect again')
    await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')

    await page.goto('/c/acme-lab/console/node4/214')
    await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
    await log.closeAll(code)
    await expect(page.getByTestId('console-status')).toHaveText(text)
    await expect(page).toHaveURL(/\/console\/node4\/214$/)
  })
}

test('4b. ticket error (409 not running): panel stays with the reason', async ({ page, context }) => {
  await fakeVnc(context)
  await signIn(page)
  await page.route('**/vms/node4/214/console', (route) =>
    route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'not_running', detail: 'VM 214 is stopped' }) }))
  await page.goto('/guests/214')
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 5000 })
  await expect(page.getByTestId('console-status')).not.toHaveText('')
  await expect(page.getByTestId('console-connect')).toHaveText('Connect again')
})

test('4c. the server closes at once with 1008 (refused ticket): panel stays with the reason', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await context.routeWebSocket(/\/console\/ws/, (ws) => { log.opened += 1; ws.close({ code: 1008, reason: 'refused' }) })
  await page.goto('/guests/214')
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 5000 })
  await expect(page.getByTestId('console-status')).toHaveText(/refused/)
})

test('4d. Disconnect clicked in the same moment the socket drops: never a blank panel', async ({ page, context }) => {
  for (let i = 0; i < 6; i++) {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    const btn = await page.getByTestId('console-disconnect').elementHandle()
    // alternate the order: drop first, then click; click first, then drop
    if (i % 2) { await Promise.all([log.closeAll(4000), btn.evaluate((b) => b.click())]) } else { await Promise.all([btn.evaluate((b) => b.click()), log.closeAll(4000)]) }
    await page.waitForTimeout(300)
    const count = await page.getByTestId('console').count()
    if (count) {
      // kept: it must show a reason and Connect again, not a blank connected box
      await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
      await expect(page.getByTestId('console-status')).toHaveText(/\S/)
      await expect(page.getByTestId('console-connect')).toBeVisible()
    }
    await context.unrouteAll({ behavior: 'ignoreErrors' }).catch(() => {})
  }
})

test('regression S1 (4e). the VM stops while the console panel is open: the panel stays with its reason', async ({ page, context }) => {
  // UI-07 §3 lists "VM stopped" among the cases that keep the panel with the reason; the report claims it. On the VM
  // page consoleOpen = dialog === 'console' && !consoleWhy, and consoleWhy becomes "Not running" when the VM stops,
  // so the panel unmounts and the reason ("Proxmox ended the console …") is never seen. Pre-existing on main.
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  const res = await page.request.post('/api/v1/vms/node4/266/power', { headers: { 'X-Overvisor-Intent': '1' }, data: { action: 'stop', confirm: 'queue2' } })
  expect(res.status()).toBeLessThan(300)
  await log.closeAll(1000)  // the API closes with 1000 when the Proxmox side ends
  // the page learns the new status (task tray / refresh)
  // R2 (re-review): with the panel open the Console button is not dimmed; the page has learned the stop when the bar
  // shows Console's reason, which is the button's description
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  await expect(page.getByTestId('action-console')).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('action-console')).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  await expect(page.getByTestId('console')).toHaveCount(1)
  await expect(page.getByTestId('console-status')).toHaveText(/Proxmox ended the console/)
})
