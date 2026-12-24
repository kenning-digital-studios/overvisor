// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 re-review: the review fixes S1, L1, L2 checked from the server's side
// (fake VNC server per context, as e2e/ui07-review.spec.js) and in the ways the person reaches the console panel.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const signIn = (page, extra = '') => page.goto(`/__mock/session?role=admin&task_ms=1200${extra}`)
const consoleButton = (page) => page.getByTestId('vm-actions').locator('[data-action="console"]')
const power = (page, vmid, action, confirm) => page.request.post(`/api/v1/vms/node4/${vmid}/power`, { headers: { 'X-Overvisor-Intent': '1' }, data: { action, ...(confirm ? { confirm } : {}) } })

// copied from e2e/ui07-review.spec.js (a spec file cannot be imported without registering its tests)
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

test('S1 server side: VM stopped, server closes 1000: panel kept, socket closed 1/1, Connect again gated, Console closes it, nothing reopens', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await log.closeAll(1000)
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'closed')
  await expect(page.getByTestId('console-status')).toHaveText('Proxmox ended the console. Connect again.')
  await expect(page.getByTestId('console-connect')).toBeFocused()
  // R2 (re-review): with the panel open the Console button is not dimmed; the page has learned the stop when the bar
  // shows Console's reason, which is the button's description
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  await expect(page.getByTestId('action-console')).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('action-console')).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  await expect(page.getByTestId('console-connect')).toHaveAttribute('aria-disabled', 'true')
  // the inline reason for Connect (UI-03 GatedButton) and the bar's reason for Console
  await expect(page.getByTestId('console')).toContainText('the VM is not running')
  await expect(page.getByTestId('vm-actions-why')).toContainText('Console:')
  // a click on the dimmed Connect again opens nothing
  await page.getByTestId('console-connect').click({ force: true })
  await page.waitForTimeout(500)
  expect([log.opened, log.closed]).toEqual([1, 1])
  // a real mouse click (not only Enter) on the Console button closes the panel (R2: it is no longer aria-disabled while
  // open; force is kept from the re-review and changes nothing here)
  await consoleButton(page).click({ force: true })
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect(consoleButton(page)).toHaveAttribute('aria-pressed', 'false')
  await expect(consoleButton(page)).toBeFocused()
  await consoleButton(page).click({ force: true })
  await page.waitForTimeout(300)
  await expect(page.getByTestId('console')).toHaveCount(0)
  expect([log.opened, log.closed]).toEqual([1, 1])
})

test('S1 then the VM starts again with the panel still open: it connects again by itself, one socket (observation O1)', async ({ page, context }) => {
  test.setTimeout(90_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  await openPanel(page, '/guests/266')
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await log.closeAll(1000)
  // R2 (re-review): with the panel open the Console button is not dimmed; the page has learned the stop when the bar
  // shows Console's reason, which is the button's description
  await expect(page.locator('#vm-why-console')).toContainText('Console:', { timeout: 40_000 })
  await expect(page.getByTestId('action-console')).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('action-console')).toHaveAttribute('aria-describedby', /(^| )vm-why-console( |$)/)
  expect((await power(page, 266, 'start')).status()).toBeLessThan(300)
  await expect(page.locator('#vm-why-console')).toHaveCount(0, { timeout: 40_000 })  // R2: the reason is gone once it runs
  await page.waitForTimeout(1500)
  // observed: the panel connects again by itself (Console's autoConnect effect re-runs when `running` turns true);
  // one new socket, the old one stays closed, nothing leaks
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected')
  expect([log.opened, log.closed]).toEqual([2, 1])
})

test('L1 server side: blocked Pop out keeps the one socket open; closing the panel afterwards closes it 1/1', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await page.addInitScript(() => { window.open = () => null })
  await signIn(page)
  await openPanel(page)
  await page.getByTestId('console-popout').click()
  await expect(page.getByTestId('console-popout-blocked')).toBeVisible()
  await page.waitForTimeout(300)
  expect([log.opened, log.closed]).toEqual([1, 0])
  await page.getByTestId('console-disconnect').click()
  await expect(page.getByTestId('console')).toHaveCount(0)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
})

test('L2 server side: pop-out opened by URL in the second cluster: Disconnect twice, one close, lands on the VM page', async ({ page, context }) => {
  const log = await fakeVnc(context)
  await signIn(page)
  await page.route('**/api/v1/clusters/lab2/vms/lab-a/201/console', (r) => r.fulfill({ json: { port: 5900, ticket: 't' } }))
  await page.goto('/c/lab2/console/lab-a/201')
  await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
  await page.evaluate(() => { const b = /** @type {HTMLElement} */ (document.querySelector('[data-testid="console-disconnect"]')); b.click(); b.click() })
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])
})

test('?do=console on a template opens no panel (the deep link checks the reasons consoleOpen no longer re-checks)', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/901?do=console')
  await expect(page.getByRole('heading', { level: 1 })).toContainText('debian-13-cloud')
  await page.waitForTimeout(800)
  await expect(page.getByTestId('console')).toHaveCount(0)
})

test('regression R1. console open on a running VM, then the palette goes to a template: no console panel on the template', async ({ page, context }) => {
  // Vm.jsx keeps `dialog` across guests (the page stays mounted for /guests/:vmid). Before the S1 fix consoleOpen was
  // dialog === 'console' && !consoleWhy, so the panel hid on a guest that has no console; now it shows there.
  const log = await fakeVnc(context)
  await signIn(page)
  await openPanel(page, '/guests/214')
  await paletteTo(page, 'debian-13-cloud', /\/guests\/901$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('debian-13-cloud')
  await expect.poll(() => [log.opened, log.closed]).toEqual([1, 1])  // crm1's socket ended
  await expect(page.getByTestId('console')).toHaveCount(0)
})

test('regression R1b. console open, then the palette goes to a stopped VM: no console panel there', async ({ page, context }) => {
  test.setTimeout(60_000)
  const log = await fakeVnc(context)
  await signIn(page, '&task_ms=200')
  expect((await power(page, 266, 'stop', 'queue2')).status()).toBeLessThan(300)
  await openPanel(page, '/guests/214')
  await paletteTo(page, 'queue2', /\/guests\/266$/)
  await expect(page.getByRole('heading', { level: 1 })).toContainText('queue2')
  // the page knows queue2 is stopped (before the fleet refresh it still thinks it runs, and the carried-over panel even
  // auto-connects: that part is pre-existing, as on main)
  await expect(page.getByTestId('action-console')).toHaveAttribute('aria-disabled', 'true', { timeout: 20_000 })
  // (the fake server does not end the socket when the VM stops, so socket counts say nothing here)
  await expect(page.getByTestId('console')).toHaveCount(0)
})
