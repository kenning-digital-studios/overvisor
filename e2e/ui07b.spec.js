// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07b: re-review 2's R4. A connection that drops moves focus to Connect again only when
// focus was in the console (its screen fell away with it, S1/N12); someone reading elsewhere keeps focus and scroll.
// regression R4 (e2e/ui07-rereview2.spec.js) covers the scroll; these cover where focus goes, which preventScroll alone
// would not. Helpers copied from e2e/ui07-rereview2.spec.js; fake VNC server, no real system.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page, extra = '') => page.goto(`/__mock/session?role=admin&task_ms=1200${extra}`)
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')
/** Every POST for a console ticket (…/<node>/<vmid>/console), so "no ticket for B" can be asserted. */
const watchTickets = (page) => {
  const t = []
  page.on('request', (r) => { if (r.method() === 'POST' && /\/console$/.test(new URL(r.url()).pathname)) t.push(new URL(r.url()).pathname) })
  return t
}
const inApp = (page, path) => page.evaluate((p) => { history.pushState(null, '', p); dispatchEvent(new PopStateEvent('popstate')) }, path)

// copied from e2e/ui07-fix2.spec.js (itself from e2e/ui07-rereview.spec.js) (a spec file cannot be imported without registering its tests)
async function fakeVnc(context) {
  const log = { opened: 0, closed: 0, urls: [], live: new Set() }
  const ends = new Map()
  await context.routeWebSocket(/\/console\/ws/, (ws) => {
    log.opened += 1
    log.urls.push(ws.url())
    log.live.add(ws)
    let ended = false
    const end = () => { if (!ended) { ended = true; log.closed += 1; log.live.delete(ws) } }
    ends.set(ws, end)  // re-review: closeAll and the page's close event count one close, not two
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
    for (const w of [...log.live]) { ends.get(w)(); await w.close({ code, reason }).catch(() => {}) }
  }
  return log
}



async function openPanel(page, path = '/guests/214') {
  await page.goto(path)
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
}

/** Hardware tab, scrolled to the bottom: the console panel is above, out of view. */
async function readFurtherDown(page) {
  await page.setViewportSize({ width: 1440, height: 600 })
  await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').click()
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
  await page.waitForTimeout(300)
  const y = await page.evaluate(() => window.scrollY)
  expect(y).toBeGreaterThan(200)
  return y
}
const focusedTestid = (page) => page.evaluate(() => (document.activeElement === document.body ? 'body' : document.activeElement?.getAttribute('data-testid') ?? document.activeElement?.tagName))

test('R4: focus never in the console (reading): the idle timeout leaves focus on <body> and the page where it was', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await page.goto('/guests/214')
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.getByRole('heading', { level: 1 }).click()  // out of the VNC screen (connect focused it), onto plain text
  const y0 = await readFurtherDown(page)
  await page.evaluate(() => { /** @type {HTMLElement} */ (document.activeElement)?.blur?.() })
  await log.closeAll(4000)
  await expect(page.getByTestId('console-status')).toHaveText('Closed after 30 minutes without keyboard or mouse input.')
  await page.waitForTimeout(500)
  expect(await focusedTestid(page)).toBe('body')
  expect(Math.abs((await page.evaluate(() => window.scrollY)) - y0)).toBeLessThan(5)
})

test('R4: focus on the screen, then a click on plain text elsewhere: the drop leaves focus on <body>', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-screen').click()  // focus in the console
  expect(await page.evaluate(() => !!document.activeElement?.closest('[data-testid="console"]'))).toBe(true)
  await page.getByRole('heading', { level: 1 }).click()  // plain text: focus goes to <body>, the screen stays
  expect(await focusedTestid(page)).toBe('body')
  await log.closeAll(1006)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await page.waitForTimeout(500)
  expect(await focusedTestid(page)).toBe('body')
})

test('R4 keeps N12: focus on the screen while reading further down: Connect again gets focus, and the page does not jump', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.setViewportSize({ width: 1440, height: 600 })
  await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').click()
  await page.getByTestId('console-screen').click()  // focus on the screen, then scroll away with the wheel's equivalent
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
  await page.waitForTimeout(300)
  const y0 = await page.evaluate(() => window.scrollY)
  expect(y0).toBeGreaterThan(200)
  expect(await page.evaluate(() => !!document.activeElement?.closest('[data-testid="console-screen"]'))).toBe(true)
  await log.closeAll(4000)
  await expect(page.getByTestId('console-connect')).toBeFocused()
  expect(Math.abs((await page.evaluate(() => window.scrollY)) - y0)).toBeLessThan(5)
})
