// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07b review: where focus goes, and whether the page moves, when the console
// connection drops without the person ending it. Every disconnect kind (4000 idle, 1000 Proxmox ended / VM stopped,
// 1008 refused, 1011, 4001, 1006 lost, an RFB security failure), from every starting point (the screen, a toolbar button
// that goes away, a control that stays, elsewhere on the page, <body>), at the top and far down the page; the pop-out.
// Helpers copied from e2e/ui07b.spec.js; fake VNC server, no real system.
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
  await page.evaluate(() => { /** @type {HTMLElement} */ (document.activeElement)?.blur?.() })  // the tab link keeps focus after its click
  return y
}
const focusedTestid = (page) => page.evaluate(() => (document.activeElement === document.body ? 'body' : document.activeElement?.getAttribute('data-testid') ?? document.activeElement?.tagName))
const power = (page, vmid, action, confirm) => page.request.post(`/api/v1/vms/node4/${vmid}/power`, { headers: { 'X-Overvisor-Intent': '1' }, data: { action, ...(confirm ? { confirm } : {}) } })
const scrollY = (page) => page.evaluate(() => window.scrollY)
const KINDS = [
  [4000, 'Closed after 30 minutes without keyboard or mouse input.'],
  [1000, 'Proxmox ended the console. Connect again.'],
  [1008, 'The console was refused (the ticket expired, or you are not allowed). Connect again.'],
  [1011, 'The console connection failed on the server.'],
  [4001, 'The console was closed: the browser sent a message the server does not pass on.'],
  [1006, 'The connection to the console was lost.'],
]

for (const [code, text] of KINDS) {
  test(`review: focus on the screen, ${code}: Connect again gets focus (N12), the page stays at the top`, async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await page.getByTestId('console-screen').click()
    const y0 = await scrollY(page)
    await log.closeAll(code)
    await expect(page.getByTestId('console-status')).toHaveText(text)
    await expect(page.getByTestId('console-connect')).toBeFocused()
    expect(Math.abs((await scrollY(page)) - y0)).toBeLessThan(5)
    expect([log.opened, log.closed]).toEqual([1, 1])
  })

  test(`review: reading far down with focus on <body> (never in the console), ${code}: no jump, focus stays on <body>`, async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await page.getByRole('heading', { level: 1 }).click()
    const y0 = await readFurtherDown(page)
    expect(await focusedTestid(page)).toBe('body')
    await log.closeAll(code)
    await expect(page.getByTestId('console-status')).toHaveText(text)
    await page.waitForTimeout(400)
    expect(await focusedTestid(page)).toBe('body')
    expect(Math.abs((await scrollY(page)) - y0)).toBeLessThan(5)
  })

  test(`review: focus on a console toolbar button that goes away (Fit), ${code}: Connect again gets focus`, async ({ page, context }) => {
    const log = await fakeVnc(context)
    await signIn(page)
    await openPanel(page)
    await page.getByTestId('console-scale').focus()
    await log.closeAll(code)
    await expect(page.getByTestId('console-status')).toHaveText(text)
    await expect(page.getByTestId('console-connect')).toBeFocused()
  })
}

test('review: focus on Ctrl+Alt+Del (clicked), lost connection: Connect again gets focus', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-cad').click()
  await expect(page.getByTestId('console-cad')).toBeFocused()
  await log.closeAll(1006)
  await expect(page.getByTestId('console-connect')).toBeFocused()
})

test('review: focus on Pop out (stays after the drop), 4000: focus stays on Pop out', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-popout').focus()
  await log.closeAll(4000)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await page.waitForTimeout(400)
  await expect(page.getByTestId('console-popout')).toBeFocused()
})

test('review: focus on the screen, then on a page control far down (Tab to another element), 4000: focus and scroll stay', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.setViewportSize({ width: 1440, height: 600 })
  await page.getByTestId('console-screen').click()
  const tab = page.getByTestId('vm-tabs').locator('[data-tab="hardware"]')
  await tab.click()
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
  await page.waitForTimeout(300)
  // the last focusable element on the page, far below the console
  await page.evaluate(() => { const all = [...document.querySelectorAll('main button, main a[href]')].filter((e) => e.offsetParent); all.at(-1).focus({ preventScroll: true }) })
  const was = await page.evaluate(() => document.activeElement.outerHTML.slice(0, 120))
  const y0 = await scrollY(page)
  expect(y0).toBeGreaterThan(200)
  await log.closeAll(4000)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await page.waitForTimeout(400)
  expect(await page.evaluate(() => document.activeElement.outerHTML.slice(0, 120))).toBe(was)
  expect(Math.abs((await scrollY(page)) - y0)).toBeLessThan(5)
})

test('review: focus on the screen, Tab out, then a click on plain text, 1006: focus stays on <body>', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-screen').click()
  await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').focus()  // focus to another element (relatedTarget set)
  await page.getByRole('heading', { level: 1 }).click()
  expect(await focusedTestid(page)).toBe('body')
  await log.closeAll(1006)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await page.waitForTimeout(400)
  expect(await focusedTestid(page)).toBe('body')
})

test('review: RFB security failure (refused before connect completes): focus stays where it was, no jump', async ({ page, context }) => {
  // the fake server offers no security type the client accepts: noVNC reports securityfailure, then disconnect
  await context.routeWebSocket(/\/console\/ws/, (ws) => {
    ws.send(Buffer.from('RFB 003.008\n'))
    let n = 0
    ws.onMessage(() => { n += 1; if (n === 1) ws.send(Buffer.concat([Buffer.from([0, 0, 0, 0, 6]), Buffer.from('nope!!')])) })
  })
  await context.addInitScript(() => {
    const P = globalThis.WebSocket.prototype
    for (let q = Object.getPrototypeOf(P); q && q !== EventTarget.prototype && q !== Object.prototype; q = Object.getPrototypeOf(q)) {
      for (const k of Object.getOwnPropertyNames(q)) if (k !== 'constructor' && !Object.prototype.hasOwnProperty.call(P, k)) Object.defineProperty(P, k, Object.getOwnPropertyDescriptor(q, k))
    }
  })
  await signIn(page)
  await page.goto('/guests/214')
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed', { timeout: 10_000 })
  await expect(page.getByTestId('console-status')).toContainText(/Refused|lost|closed|failed/)
  await page.waitForTimeout(400)
  // focus was on the Console button (outside the console): it is not pulled into the console
  await expect(consoleButton(page)).toBeFocused()
})

test('review: the VM stops while the person reads far down (focus on <body>): the panel keeps its reason, the page does not jump', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  await page.getByRole('heading', { level: 1 }).click()
  const y0 = await readFurtherDown(page)
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await log.closeAll(1000)
  await expect(page.getByTestId('console-status')).toHaveText('Proxmox ended the console. Connect again.')
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  expect(await focusedTestid(page)).toBe('body')
  // the reason line that appears under the action bar shifts the page by its own height (about 44 px); the page does
  // not go to the console: still far down, Connect again above the viewport
  const y1 = await scrollY(page)
  console.log(`VM stop: scrollY ${y0} -> ${y1}`)
  expect(Math.abs(y1 - y0)).toBeLessThan(80)
  expect(await page.getByTestId('console-connect').evaluate((e) => e.getBoundingClientRect().bottom)).toBeLessThan(0)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('review: pop-out window, focus on the screen, 4000: Connect again gets focus', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await page.goto('/console/node4/214')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 15_000 })  // autoConnect
  await page.getByTestId('console-screen').click()
  await log.closeAll(4000)
  await expect(page.getByTestId('console-connect')).toBeFocused()
})

// FINDING F1 (low). The idle timeout (4000) is most likely while the person is in another window or tab. Chromium tells
// the page it lost the window by firing blur and focusout on the focused element with no relatedTarget, while
// document.activeElement stays on it and document.hasFocus() turns false. onFocusOut then sees an element that is still
// in the document and clears focusInside, so when the screen goes away meanwhile, Connect again does not get focus on
// return: N12 no longer holds in the case it matters most. (Headless Chromium here cannot take window focus away, so the
// deactivation is dispatched as Chromium dispatches it, with hasFocus() false for that moment.)
test('review F1 (fixed): focus on the screen, the window loses focus, the idle timeout fires while away: Connect again should get focus (N12)', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-screen').click()
  expect(await page.evaluate(() => !!document.activeElement?.closest('[data-testid="console-screen"]'))).toBe(true)
  await page.evaluate(async () => {
    const el = document.activeElement
    const had = document.hasFocus
    document.hasFocus = () => false
    el.dispatchEvent(new FocusEvent('blur', { bubbles: false }))
    el.dispatchEvent(new FocusEvent('focusout', { bubbles: true, relatedTarget: null }))
    window.dispatchEvent(new FocusEvent('blur'))
    await new Promise((r) => setTimeout(r, 50))  // past onFocusOut's microtask
    document.hasFocus = had
  })
  await log.closeAll(4000)
  await expect(page.getByTestId('console-status')).toHaveText('Closed after 30 minutes without keyboard or mouse input.')
  await page.waitForTimeout(400)
  await expect(page.getByTestId('console-connect')).toBeFocused()
})
