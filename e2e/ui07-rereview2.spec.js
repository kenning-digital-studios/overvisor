// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 re-review 2: R1 (the console panel belongs to its guest) checked over
// every in-app route to another guest the fixes' tests did not take (guest list, Back/Forward, the cluster switcher
// menu), that nothing on the other guest is lost (?do=, ?panel=), and that the guest key does not close the panel on
// the same guest (its own tabs, fleet refreshes, a migration away and back). Regression R4 (was FINDING R4) is fixed by
// UI-07b; its body is unchanged.
// Fake VNC server as in e2e/ui07-fix2.spec.js; no real system.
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
/** In-app navigation (the Vm page stays mounted): the search palette, as a person goes from one guest to another. */
async function paletteTo(page, query, url) {
  await page.getByRole('heading', { level: 1 }).click()  // keyboard out of the VNC screen
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /Search guests/ }).fill(query)
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toBeVisible()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(url)
}

/** After leaving A: A's socket ended, nothing new opened, no ticket for anything but A, and no panel. */
async function noCarryOver(page, log, tickets, aVmid = 214) {
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  await page.waitForTimeout(1500)  // time for a carried-over panel to fetch a ticket and connect
  expect(log.opened).toBe(1)
  expect(tickets.every((t) => t.endsWith(`/${aVmid}/console`))).toBe(true)
  expect(tickets).toHaveLength(1)
  await expect(page.getByTestId('console')).toHaveCount(0)
}

test('R1 route: the Guests list, then a click on B\'s row: no panel and no socket or ticket for B', async ({ page, context }) => {
  const log = await fakeVnc(context)
  const tickets = watchTickets(page)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Guests' }).click()
  await expect(page).toHaveURL(/\/guests$/)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  await page.locator('[data-testid=guest-table] tr[data-vmid="266"]').getByRole('link', { name: 'queue2' }).click()
  await expect(page).toHaveURL(/\/guests\/266$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('queue2')
  await noCarryOver(page, log, tickets)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
})

test('R1 route: Back and Forward between A (console open) and B never bring the panel back or connect', async ({ page, context }) => {
  const log = await fakeVnc(context)
  const tickets = watchTickets(page)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await paletteTo(page, 'queue2', /\/guests\/266$/)
  await noCarryOver(page, log, tickets)
  await page.goBack()
  await expect(page).toHaveURL(/\/guests\/214$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
  await page.waitForTimeout(1500)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  await page.goForward()
  await expect(page).toHaveURL(/\/guests\/266$/)
  await page.waitForTimeout(1500)
  await expect(page.getByTestId('console')).toHaveCount(0)
  expect([log.opened, log.closed]).toEqual([1, 1])
  expect(tickets).toHaveLength(1)
  // now a console on B, then Back to A: B's socket ends, nothing on A opens
  await consoleButton(page).click()
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.getByRole('heading', { level: 1 }).click()
  await page.goBack()
  await expect(page).toHaveURL(/\/guests\/214$/)
  await expect.poll(() => [log.opened, log.closed]).toEqual([2, 2])
  await page.waitForTimeout(1500)
  expect(log.opened).toBe(2)
  expect(tickets.filter((t) => t.endsWith('/214/console'))).toHaveLength(1)
  await expect(page.getByTestId('console')).toHaveCount(0)
})

test('R1 route: the cluster switcher menu to lab2, a lab2 guest, then Back to acme-lab\'s A: no panel, one socket', async ({ page, context }) => {
  const log = await fakeVnc(context)
  const tickets = watchTickets(page)
  await signIn(page)
  await openPanel(page, '/c/acme-lab/guests/214')
  await page.getByRole('heading', { level: 1 }).click()
  await page.getByTestId('cluster-switcher').click()
  await page.getByTestId('cluster-switcher-menu').locator('[data-testid="switcher-item"][data-cluster="lab2"]').click()
  await expect(page).toHaveURL(/\/c\/lab2$/)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  await inApp(page, '/c/lab2/guests/201')
  await expect(page.getByRole('heading', { level: 1 })).toContainText('runner1')
  await noCarryOver(page, log, tickets)
  await page.goBack()
  await page.goBack()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/214$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
  await page.waitForTimeout(1500)
  await expect(page.getByTestId('console')).toHaveCount(0)
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('R1 same guest: A\'s own tabs and two fleet refreshes keep the panel and its one socket', async ({ page, context }) => {
  test.setTimeout(60_000)
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').click()
  await expect(page).toHaveURL(/\/guests\/214\/hardware$/)
  await page.getByTestId('vm-tabs').locator('a').first().click()
  await expect(page).toHaveURL(/\/guests\/214$/)
  await page.waitForTimeout(22_000)  // FLEET_REFRESH_MS is 10 s for a live cluster: two refreshes, new guest objects
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected')
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'true')
  expect([log.opened, log.closed]).toEqual([1, 0])
})

test('R1 nothing on B lost: from A with the console open to B?do=migrate, B\'s Migrate dialog opens', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await inApp(page, '/guests/266?do=migrate')
  await expect(page.getByRole('heading', { level: 1 })).toContainText('queue2')
  await expect(page.getByRole('dialog')).toContainText(/Migrate/, { timeout: 10_000 })
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
})

test('R1 nothing on B lost: from A with the console open to B?panel=cpu, B\'s side panel opens', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await inApp(page, '/guests/266?panel=cpu')
  await expect(page.getByTestId('side-panel').getByTestId('panel-title')).toHaveText(/Processor · queue2/, { timeout: 10_000 })
  await expect(page).toHaveURL(/\/guests\/266\?panel=cpu$/)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
})

test('R1 same VM, migrated away and back with the panel closed by the move: the panel does not come back, nothing connects', async ({ page, context }) => {
  // Kills mutant Q3 (the reset effect keyed by vmid only): consoleOpen hides the panel on the new node, but without the
  // reset `dialog` stays 'console' and `consoleFor` the old node, so the move back re-opened and re-connected it.
  test.setTimeout(120_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  const mig = (from, to) => page.request.post(`/api/v1/vms/${from}/266/migrate`, { headers: { 'X-Overvisor-Intent': '1' }, data: { target: to, online: true } })
  expect((await mig('node4', 'node2')).status()).toBeLessThan(300)
  await expect(page.getByTestId('vm-node')).toContainText('node2', { timeout: 40_000 })
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
  expect((await mig('node2', 'node4')).status()).toBeLessThan(300)
  await expect(page.getByTestId('vm-node')).toContainText('node4', { timeout: 40_000 })
  await page.waitForTimeout(1500)
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('R2: with the panel open on a running VM the Console button points to no missing description', async ({ page, context }) => {
  // Kills mutant Q11 (aria-describedby="vm-why-console" while there is no such element).
  await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await expect(page.locator('#vm-why-console')).toHaveCount(0)
  const ids = ((await consoleButton(page).getAttribute('aria-describedby')) ?? '').split(/\s+/).filter(Boolean)
  for (const id of ids) await expect(page.locator(`[id="${id}"]`)).toHaveCount(1)
})

test('regression R4. the connection drops while the person reads further down the page: the page should not jump to the console', async ({ page, context }) => {
  // Console.jsx (S1 fix): on a disconnect the person did not cause, focus on <body> goes to Connect again. noVNC has
  // removed its screen by then, so "focus fell from the screen" and "the person was reading, nothing focused" look the
  // same, and focus() scrolls Connect again into view: here from the bottom of the Hardware tab to the top of the page.
  const log = await fakeVnc(context)
  await page.setViewportSize({ width: 1440, height: 600 })
  await signIn(page)
  await openPanel(page, '/guests/214')
  await page.getByTestId('vm-tabs').locator('[data-tab="hardware"]').click()
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
  await page.waitForTimeout(300)
  const y0 = await page.evaluate(() => window.scrollY)
  expect(y0).toBeGreaterThan(200)  // the console panel is above, out of view
  await page.evaluate(() => { /** @type {HTMLElement} */ (document.activeElement)?.blur?.() })  // reading: focus on <body>
  await log.closeAll(4000)  // the API's idle timeout (30 minutes without console input)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await expect(page.getByTestId('console-status')).toContainText(/\S/)
  await page.waitForTimeout(500)
  expect(Math.abs((await page.evaluate(() => window.scrollY)) - y0)).toBeLessThan(5)  // observed: 752 -> 0
})
