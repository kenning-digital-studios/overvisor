// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 re-review fixes: R1 the console panel belongs to the guest it was opened
// for; R2 the Console button is not dimmed while it closes the open panel; R3 the paths no test reached before (the
// ?do=console deep link that opens, Console in More with large text).
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page, extra = '') => page.goto(`/__mock/session?role=admin&task_ms=1200${extra}`)
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')
const power = (page, vmid, action, confirm) => page.request.post(`/api/v1/vms/node4/${vmid}/power`, { headers: { 'X-Overvisor-Intent': '1' }, data: { action, ...(confirm ? { confirm } : {}) } })

// copied from e2e/ui07-rereview.spec.js (a spec file cannot be imported without registering its tests)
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
/** In-app navigation (the Vm page stays mounted): the search palette, as a person goes from one guest to another. */
async function paletteTo(page, query, url) {
  await page.getByRole('heading', { level: 1 }).click()  // keyboard out of the VNC screen
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /Search guests/ }).fill(query)
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toBeVisible()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(url)
}
/** 200 % text size (a person's browser setting): the action bar then has room for no button, Console goes into More. */
const largeText = (page) => page.addInitScript(() => {
  document.addEventListener('DOMContentLoaded', () => { const s = document.createElement('style'); s.textContent = 'html{font-size:32px}'; document.head.append(s) })
})

test('R1: console open on running VM A, then the palette goes to running VM B: no socket to B, no panel there', async ({ page, context }) => {
  const log = await fakeVnc(context)
  const tickets = []
  page.on('request', (r) => { if (r.method() === 'POST' && /\/console$/.test(new URL(r.url()).pathname)) tickets.push(new URL(r.url()).pathname) })
  await signIn(page)
  await openPanel(page, '/guests/214')
  await paletteTo(page, 'queue2', /\/guests\/266$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('queue2')
  await expect(consoleButton(page)).not.toHaveAttribute('aria-disabled', 'true')  // B runs: it could have a console
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])  // A's socket ended
  await page.waitForTimeout(1500)  // time for a carried-over panel to fetch a ticket and connect
  expect(log.opened).toBe(1)
  expect(log.urls.every((u) => u.includes('/214/console/ws'))).toBe(true)
  expect(tickets.filter((t) => /\/266\/console$/.test(t))).toEqual([])  // not even a ticket for B
  expect(tickets).toHaveLength(1)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  // one click opens B's console as usual
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  expect(log.urls.at(-1)).toContain('/266/console/ws')
})

test('R1: A, then B, then back to A: the panel does not come back on A by itself', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await paletteTo(page, 'queue2', /\/guests\/266$/)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await paletteTo(page, 'crm1', /\/guests\/214$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
  await page.waitForTimeout(1500)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('R3: ?do=console on a running VM opens the panel and connects, once', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await page.goto('/guests/214?do=console')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await expect(page).toHaveURL(/\/guests\/214$/)  // the ?do= is used up
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
  expect(log.opened).toBe(1)
})

test('R2: VM stopped with the panel open: Console is not dimmed, says why as its description, and a plain click closes it', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await log.closeAll(1000)
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  const btn = consoleButton(page)
  await expect(btn).not.toHaveAttribute('aria-disabled', 'true')
  await expect(btn).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  await expect(btn).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByTestId('console')).toHaveCount(1)
  await btn.click()  // no force: Playwright's actionability check passes, as it would for any enabled button
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(btn).toBeFocused()
  // closed: now it cannot open (the VM is stopped), so it is dimmed with the same reason
  await expect(btn).toHaveAttribute('aria-disabled', 'true')
  await expect(btn).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  await btn.click({ force: true })
  await page.waitForTimeout(300)
  await expect(page.getByTestId('console')).toHaveCount(0)
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('R3: large text (Console in More): Disconnect puts focus on More', async ({ page, context }) => {
  await fakeVnc(context)
  await page.setViewportSize({ width: 390, height: 900 })
  await largeText(page)
  await signIn(page)
  await page.goto('/guests/214')
  await expect(page.getByTestId('vm-actions')).toHaveAttribute('data-collapsed', /\d/)
  await expect(consoleButton(page)).toHaveCount(0)
  await page.getByTestId('menu-more').click()
  await page.getByTestId('more-console').click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.getByTestId('console-disconnect').click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(page.getByTestId('menu-more')).toBeFocused()
})

test('R3: large text, VM stopped with the panel open: More > Console is not disabled and closes the panel', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await page.setViewportSize({ width: 390, height: 900 })
  await largeText(page)
  await signIn(page, '&task_ms=200')
  await page.goto('/guests/266')
  await page.getByTestId('menu-more').click()
  await page.getByTestId('more-console').click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await log.closeAll(1000)
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  await page.getByTestId('menu-more').click()
  const item = page.getByTestId('more-console')
  await expect(item).not.toHaveAttribute('aria-disabled', 'true')
  await item.click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  // closed, the item says why it cannot open
  await page.getByTestId('menu-more').click()
  await expect(page.getByTestId('more-console')).toHaveAttribute('aria-disabled', 'true')
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('R1: the VM migrates to another node with the panel open: the panel closes, nothing connects to the new node by itself', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  const res = await page.request.post('/api/v1/vms/node4/266/migrate', { headers: { 'X-Overvisor-Intent': '1' }, data: { target: 'node2', online: true } })
  expect(res.status()).toBeLessThan(300)
  await expect(page.getByTestId('vm-node')).toContainText('node2', { timeout: 40_000 })
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  await page.waitForTimeout(1500)
  expect(log.opened).toBe(1)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
})

test('R1: console open in acme-lab, then in-app to a guest of the second cluster: no panel there, the socket ended', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  // in-app (no reload): the router follows history
  await page.evaluate(() => { history.pushState(null, '', '/c/lab2/guests/201'); dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('runner1')
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  await page.waitForTimeout(1000)
  expect(log.opened).toBe(1)
  await expect(page.getByTestId('console')).toHaveCount(0)
})
