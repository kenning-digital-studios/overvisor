// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2, independent review of the page. Each test says what should be; a number is that of a finding.
// All of them are repaired, so none is marked as failing any more. In the groups "NET-01's findings" the number is that
// of the same review of NET-01's page (network-p2.review.spec.js). Those, and the ones under "looked at, and right", hold already.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { expect, test as base } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const URL_ = '/c/acme-lab/network/sdn'
const test = base.extend({ baseURL: async ({}, use) => use(LIVE), viewport: { width: 1440, height: 1000 } }) // eslint-disable-line no-empty-pattern

const hook = async (page, q) => { const r = await page.request.get(`${LIVE}/__mock/sdn02?${q}`); expect(r.ok()).toBe(true); return r.json() }
const net = async (page, q) => expect((await page.request.get(`${LIVE}/__mock/network02?${q}`)).ok()).toBe(true)
const row = (page, kind, name) => page.locator(`[data-testid=sdn-${kind}][data-name="${name}"]`)
const field = (page, k) => page.getByTestId(`net-f-${k}`)
const submit = (page) => page.getByTestId('net-submit')
const bar = (page) => page.getByTestId('net-watch')
const state = (page) => page.getByTestId('net-confirm-state')
const reason = (page, code) => page.locator(`[data-testid=net-reason][data-code=${code}]`)
const objects = (page) => page.getByTestId('sdn-staged-objects')
const applies = async (page) => (await hook(page, '')).writes.filter((w) => w.route === 'POST apply').length
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
const spills = (page) => page.evaluate(() => [...document.querySelectorAll('dialog[open]')].flatMap((d) => [...d.querySelectorAll('*')].filter((el) => !el.closest('[data-scroll-region=x]') && el.getClientRects().length && el.getBoundingClientRect().right > d.getBoundingClientRect().right + 1).map((el) => el.outerHTML.slice(0, 80))))

async function start(page, { role = 'admin', q = 'on=1&clean=1', time = 200 } = {}) {
  await page.request.get(`${LIVE}/__mock/session?role=${role}`)
  if (q) await hook(page, q)
  await net(page, `time=${time}`)
  await page.goto(URL_)
  await expect(page.locator('[data-testid=sdn-zones], [data-testid=sdn-zone-cards]')).toBeVisible()
}
async function tabMenu(page, item) {
  await page.getByTestId('sdn-tab-menu').click()
  await page.getByTestId('sdn-tab-menu-menu').getByTestId(item).click()
}
async function menu(page, kind, name, item) {
  await row(page, kind, name).getByTestId('sdn-menu').click()
  await page.getByTestId('sdn-menu-menu').getByTestId(item).click()
}
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
async function send(page) { await ready(page); await submit(page).click(); await expect(page.getByTestId('net-dialog')).toHaveCount(0) }
/** A new VNet. In `office` it is on node1 and node2, in `dmz` on node3 alone. */
async function stage(page, zone = 'office', id = 'guest', tag = '70') {
  await tabMenu(page, 'sdn-new-vnet')
  await field(page, 'id').fill(id)
  await field(page, 'zone').selectOption(zone)
  if (tag) await field(page, 'tag').fill(tag)
  await send(page)
}
async function openStaged(page) {
  await tabMenu(page, 'sdn-do-staged')
  await expect(page.getByTestId('net-staged-panel')).toBeVisible()
}
async function apply(page) {
  await openStaged(page)
  await page.getByTestId('net-apply').click()
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
}
async function closeAll(page) {
  await page.getByTestId('net-cancel').click()
  await page.getByTestId('panel-close').click()
}
/** GET /network/sdn as `change` makes it. */
const readAs = (page, change) => page.route(/\/api\/.*\/network\/sdn$/, async (r) => { const got = await r.fetch(); const b = await got.json(); change(b.data); await r.fulfill({ response: got, json: b }) })
const watchAs = (page, watch) => page.route('**/network/watch', (r) => r.fulfill({ json: { watch: watch() }, headers: { date: new Date().toUTCString() } }))
const now = () => Date.now() / 1000
const steps = (node) => ({ node, steps: [{ text: 'Keep a copy of the new file.', command: 'cp /etc/network/interfaces.d/sdn /root/sdn.new-state', lines: [] }, { text: 'Edit the file.', command: null, lines: [`+auto guest`, `+iface guest`] }] })

// ---- what is not right ----

const lost = (more) => ({ kind: 'sdn', node: null, nodes: ['node1', 'node2', 'node3'], state: 'no_answer', started: now() - 90, since: now() - 30, by: 'admin@acme.example', recovery: [steps('node1'), steps('node2')],
  detail: 'node2, node3 do not answer by every way that did before. Overvisor goes on asking, and sends nothing to repair it: do that on the node\'s own console.', ...more })

test.describe('what is not right', () => {
  test('1: the steps of the only node that changes say which node they are for, in the bar', async ({ page }) => {
    await start(page)
    await stage(page, 'dmz')
    await hook(page, 'apply=no_answer') // node2 and node4 are silent, and only node3 changes
    await apply(page)
    await expect(state(page)).toContainText('No answer: SDN', { timeout: 10_000 })
    await closeAll(page)
    await expect(bar(page)).toContainText('node2, node4 have not answered')
    await expect(bar(page).getByTestId('net-recovery')).toContainText('ifreload -a')
    await expect(bar(page)).toContainText('node3', { timeout: 1000 })
  })
  test('1b: and in the dialog, before the apply', async ({ page }) => {
    await start(page)
    await stage(page, 'dmz')
    await openStaged(page)
    await page.getByTestId('net-apply').click()
    const part = page.getByTestId('net-apply-dialog').locator('section', { has: page.getByTestId('net-recovery') })
    await expect(part).toContainText('ifreload -a')
    await expect(part).toContainText('node3', { timeout: 1000 })
  })

  test('2: a staged zone has its type, before anybody applies it', async ({ page }) => {
    await start(page)
    await tabMenu(page, 'sdn-new-zone')
    await field(page, 'id').fill('lan')
    await send(page)
    await openStaged(page)
    await expect(objects(page).locator('[data-object="zone/lan"]')).toContainText('New')
    await expect(objects(page).locator('[data-object="zone/lan"]')).toContainText('Simple', { timeout: 1000 })
  })

  test('5: a staged subnet has its VNet', async ({ page }) => {
    await start(page)
    await tabMenu(page, 'sdn-new-subnet')
    await field(page, 'vnet').selectOption('apps')
    await field(page, 'cidr').fill('10.20.60.0/24')
    await send(page)
    await openStaged(page)
    await expect(objects(page).locator('tbody tr')).toContainText('10.20.60.0/24')
    await expect(objects(page).locator('tbody tr')).toContainText('apps', { timeout: 1000 })
  })
  test('5b: also where a subnet is deleted', async ({ page }) => {
    await start(page)
    await row(page, 'vnet', 'apps').getByTestId('sdn-open-vnet').click()
    await page.getByRole('button', { name: 'Subnet 10.20.50.0/24: actions' }).click()
    await page.getByTestId('sdn-do-delete').click()
    await ready(page)
    await expect(page.getByRole('dialog', { name: /Delete subnet/ })).toContainText('10.20.50.0/24')
    // a warning of the API may name it, and is no part of the question
    expect(await page.getByRole('dialog', { name: /Delete subnet/ }).evaluate((d) => { const c = d.cloneNode(true); c.querySelectorAll('[data-testid=net-reasons]').forEach((x) => x.remove()); return c.textContent })).toContain('apps')
  })

  test('4: every node answers again and the watch still goes on: the bar does not say that one does not', async ({ page }) => {
    let silent = ['node2', 'node3']
    await watchAs(page, () => lost({ silent }))
    await start(page)
    await expect(bar(page)).toContainText('node2, node3 have not answered')
    silent = []
    await page.waitForTimeout(3000) // asked every 2 s
    await expect(bar(page)).toContainText('SDN')
    await expect(bar(page)).not.toContainText(/Not every node has answered|do not answer/, { timeout: 1000 })
  })
  test('4b: one of two answers again: it is not named as silent any more', async ({ page }) => {
    await watchAs(page, () => lost({ silent: ['node3'] }))
    await start(page)
    await expect(bar(page)).toContainText('node3 has not answered')
    await expect(bar(page)).not.toContainText('node2, node3 do not answer', { timeout: 1000 })
  })

  test('6: a read that failed does not make "Applied only from Proxmox" true', async ({ page }) => {
    await start(page)
    await stage(page)
    await readAs(page, (d) => { d.edit = { ...d.edit, can: false, why: 'The guests could not be read.' } })
    await page.reload()
    await expect(page.getByTestId('sdn-read-only')).toContainText('The guests could not be read.')
    await expect(page.getByTestId('sdn-waiting')).toContainText('1 object, not applied')
    await expect(page.getByTestId('sdn-waiting')).not.toContainText('Applied only from Proxmox', { timeout: 1000 })
  })

  test('7: with a network staged on a node Overvisor refuses the apply: the page does not say that it goes along', async ({ page }) => {
    await start(page, { q: 'on=1' })
    await expect(page.getByTestId('sdn-staged-nodes')).toContainText('node3')
    await expect(page.getByTestId('sdn-staged-nodes')).not.toContainText('Applied with it', { timeout: 1000 })
  })

  test('8: what waits was not read in full: it cannot be thrown away either', async ({ page }) => {
    await start(page)
    await stage(page)
    await page.route(/\/api\/.*\/network\/sdn\/staged$/, async (r) => { // sdnwrite.py, `staged`: digest null, with this row
      const got = await r.fetch()
      await r.fulfill({ response: got, json: { ...(await got.json()), digest: null, refused: [{ code: 'partial', text: 'SDN could not be read completely.' }] } })
    })
    await openStaged(page)
    await expect(page.getByTestId('net-apply')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('net-throw')).toHaveAttribute('aria-disabled', 'true', { timeout: 1000 })
  })

  test('9: 16 nodes that change: the name can be typed without going through a dozen screens', async ({ page }) => {
    await start(page)
    await stage(page)
    const all = Array.from({ length: 16 }, (_, k) => `node${k + 1}`)
    await readAs(page, (d) => { d.nodes = all.map((node) => ({ node, online: true })) })
    await page.route(/\/api\/.*\/network\/sdn\/staged$/, async (r) => {
      const got = await r.fetch()
      const b = await got.json()
      const [n, s] = [b.nodes.find((x) => x.changes), b.recovery[0]]
      await r.fulfill({ response: got, json: { ...b, nodes: all.map((node) => ({ ...n, node })), recovery: all.map((node) => ({ ...s, node })) } })
    })
    await page.reload()
    await openStaged(page)
    await page.getByTestId('net-apply').click()
    await expect(page.getByTestId('net-apply-dialog').locator('details[data-changes=true]')).toHaveCount(16)
    const screens = await page.getByTestId('net-confirm').evaluate((el) => { let p = el; while (p.scrollHeight <= p.clientHeight + 5) p = p.parentElement; return p.scrollHeight / p.clientHeight })
    expect(screens).toBeLessThan(3)
  })
})

// ---- NET-01's ten findings, asked here again ----

test.describe('NET-01\'s findings', () => {
  for (const [first, word] of [['applied', 'Applied: SDN'], ['failed', 'Failed: SDN']]) {
    test(`1: an apply whose answer was lost does not get the result of the one before it (${first})`, async ({ page }) => {
      await start(page)
      await stage(page)
      await hook(page, `apply=${first}`)
      await apply(page)
      await expect(state(page)).toContainText(word, { timeout: 10_000 })
      await closeAll(page)
      await stage(page, 'office', 'other', '71')
      await hook(page, 'apply=lost-before')
      await page.reload()
      await apply(page)
      await expect(page.getByTestId('net-apply-dialog')).toHaveAttribute('data-sent', 'unknown')
      await page.waitForTimeout(3000)
      expect(await applies(page)).toBe(2)
      await expect(state(page)).toContainText('Sent, not known: SDN')
      await expect(state(page)).not.toContainText(word)
      await closeAll(page)
      await expect(bar(page)).toContainText('Sent, not known: SDN')
      await expect(bar(page).getByTestId('net-recoveries').locator('details')).toHaveCount(2)
    })
  }
  test('2: of two reads of what is staged, the one that was asked last counts', async ({ page }) => {
    await start(page)
    await stage(page)
    await openStaged(page)
    let n = 0
    await page.route('**/network/sdn/staged', async (r) => {
      const [mine, got] = [++n, await r.fetch()]
      if (mine === 1) await new Promise((yes) => setTimeout(yes, 2000))
      await r.fulfill({ response: got })
    })
    await page.getByTestId('net-read-again').click()
    await expect.poll(() => n).toBe(1)
    await page.waitForTimeout(300)
    await hook(page, 'elsewhere=1')
    await page.getByTestId('net-read-again').click()
    await expect(objects(page)).toContainText('Somebody else')
    await page.waitForTimeout(2500)
    await expect(objects(page)).toContainText('Somebody else', { timeout: 1000 })
  })
  for (const how of ['failed', 'stopped']) {
    test(`3: ${how}: the steps of every node are there after a reload when nothing answers`, async ({ page }) => {
      await start(page)
      await stage(page)
      await hook(page, `apply=${how === 'failed' ? 'failed' : 'no_answer'}`)
      await apply(page)
      await expect(state(page)).toContainText(how === 'failed' ? 'Failed: SDN' : 'No answer: SDN', { timeout: 10_000 })
      await closeAll(page)
      if (how === 'stopped') {
        await page.getByTestId('net-stop').click()
        await page.getByTestId('net-confirm').fill('acme-lab')
        await submit(page).click()
        await expect(bar(page)).toContainText('Not waited for: SDN')
      }
      await page.route('**/api/**', (r) => (r.request().url().endsWith('/clusters') || r.request().url().endsWith('/me') ? r.continue() : r.abort()))
      await page.reload()
      await expect(bar(page).getByTestId('net-recoveries').locator('details')).toHaveCount(2, { timeout: 8000 })
      await bar(page).locator('details[data-node=node2] > summary').click()
      await expect(bar(page).locator('details[data-node=node2]')).toContainText('ifreload -a')
    })
  }
  test('4: a dialog that stays open after "Applied" goes on saying it', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await stage(page)
    await apply(page)
    await expect(state(page)).toContainText('Applied: SDN', { timeout: 10_000 })
    await page.route('**/network/watch', async (r) => { const got = await r.fetch(); await r.fulfill({ response: got, headers: { ...got.headers(), date: new Date(Date.now() + 180_000).toUTCString() } }) })
    const asked = page.waitForResponse('**/network/watch')
    await page.clock.fastForward(16_000)
    await asked
    await page.waitForTimeout(300)
    await expect(state(page)).toContainText('Applied: SDN', { timeout: 1000 })
  })
  test('5: the open panel shows what the page behind it has read; an open dialog keeps what it had, and that is not applied', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await stage(page)
    await openStaged(page)
    await hook(page, 'elsewhere=1')
    await page.clock.fastForward(31_000)
    await expect(objects(page)).toContainText('Somebody else', { timeout: 3000 })
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('acme')
    await hook(page, 'write=&elsewhere=1&also=mtu:1400')
    await page.clock.fastForward('01:00:00')
    await expect(row(page, 'zone', 'internal')).toHaveAttribute('data-state', 'changed')
    await expect(page.getByTestId('net-confirm')).toHaveValue('acme')
    await expect(page.getByTestId('net-apply-dialog').getByTestId('sdn-staged-objects')).not.toContainText('internal')
    await page.getByTestId('net-confirm').fill('acme-lab')
    await submit(page).click()
    await expect(state(page)).toContainText('Changed in the meantime.')
    expect(await applies(page)).toBe(0)
  })
  test('7: "since the apply at" is the time of the apply', async ({ page }) => {
    const at = Date.parse('2026-10-05T10:00:00Z') / 1000
    await page.route('**/network/watch', (r) => r.fulfill({ json: { watch: { kind: 'sdn', node: null, nodes: ['node1', 'node2'], silent: ['node2'], state: 'no_answer', started: at, since: at + 62, by: 'admin@acme.example', detail: null, recovery: [steps('node1'), steps('node2')] } }, headers: { date: new Date((at + 90) * 1000).toUTCString() } }))
    await start(page)
    await expect(bar(page)).toContainText('node2 has not answered since the apply at 10:00:00')
  })
  test('10: a session that has ended says so, in every dialog', async ({ page }) => {
    await start(page)
    await stage(page)
    await page.route('**/network/sdn/check', (r) => r.fulfill({ status: 401, json: { error: 'unauthenticated', detail: 'malformed token' } }))
    await menu(page, 'vnet', 'staff', 'sdn-do-edit')
    await expect(field(page, 'tag')).toBeFocused()
    await field(page, 'alias').fill('x')
    await expect(page.getByTestId('net-reason')).toContainText('sign in again')
    await page.getByTestId('net-cancel').click()
    await openStaged(page)
    await page.route('**/network/sdn/apply', (r) => r.fulfill({ status: 401, json: { error: 'unauthenticated', detail: 'malformed token' } }))
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('acme-lab')
    await submit(page).click()
    await expect(state(page)).toContainText('sign in again')
  })
})

test.describe('NET-01\'s findings, on a phone', () => {
  test.use({ viewport: { width: 390, height: 844 } })
  const LONG = 'virtualisation-host-in-the-second-building-rack-04-acme'
  test('8: the reason of a refusal, and the number of warnings, are at the button', async ({ page }) => {
    await start(page)
    await tabMenu(page, 'sdn-new-vnet')
    await field(page, 'id').fill('guest')
    await field(page, 'zone').selectOption('office')
    await field(page, 'tag').fill('99')
    await expect(page.getByTestId('net-submit-reason')).toHaveText('Refused: VLAN in use.')
    await expect(page.getByTestId('net-submit-reason')).toBeInViewport()
    await page.getByTestId('net-cancel').click()
    await menu(page, 'vnet', 'staff', 'sdn-do-edit')
    await field(page, 'tag').fill('11')
    await expect(page.getByTestId('net-warned')).toHaveText('1 warning')
    await expect(page.getByTestId('net-warned')).toBeInViewport()
  })
  test('9: a node with a long name makes nothing wider than the phone', async ({ page }) => {
    const named = async (r) => { const got = await r.fetch(); await r.fulfill({ response: got, body: (await got.text()).replaceAll('node2', LONG) }) }
    await start(page)
    await stage(page)
    await page.route(/\/api\/.*\/network\/(sdn|sdn\/staged|watch)$/, (r) => (r.request().method() === 'GET' ? named(r) : r.continue()))
    await page.reload()
    await expect(page.getByTestId('sdn-zone-cards')).toBeVisible()
    expect(await overflow(page)).toBeLessThanOrEqual(0)
    await menu(page, 'zone', 'dmz', 'sdn-do-edit')
    await expect(field(page, 'nodes')).toContainText(LONG)
    expect(await spills(page)).toEqual([])
    await page.getByTestId('net-cancel').click()
    await openStaged(page)
    expect(await spills(page)).toEqual([])
    await page.getByTestId('net-apply').click()
    await expect(page.getByTestId('net-apply-dialog')).toContainText(LONG)
    expect(await spills(page)).toEqual([])
    await page.getByTestId('net-cancel').click()
    await hook(page, 'apply=no_answer')
    await page.unroute(/\/api\/.*\/network\/(sdn|sdn\/staged|watch)$/)
    await page.route(/\/network\/watch$/, named)
    await page.reload()
    await apply(page)
    await expect(state(page)).toContainText(LONG, { timeout: 10_000 })
    await closeAll(page)
    await expect(bar(page)).toContainText(LONG)
    expect(await overflow(page)).toBeLessThanOrEqual(0)
  })
})

// ---- looked at, and right ----

const json = (status, error, more = {}) => ({ status, contentType: 'application/json', body: JSON.stringify({ error, detail: `words of ${error}`, ...more }) })
const NO = { 401: json(401, 'unauthenticated'), 403: json(403, 'forbidden'), 404: json(404, 'not_found'), refused: json(409, 'refused', { refused: [{ code: 'mtu', text: 'the MTU' }] }), locked: json(409, 'locked', { command: 'pvesh x' }), 429: json(429, 'rate_limited'),
  audit: json(500, 'audit_failed'), pve: json(502, 'pve_refused', { upstream_status: 500 }), 503: json(503, 'cluster_unreachable'), lock: json(504, 'lock_unknown', { command: 'pvesh x' }) }
const UNKNOWN = { uncertain: json(504, 'write_uncertain'), gateway: { status: 502, contentType: 'text/html', body: '<html>Bad gateway</html>' }, nothing: { status: 200, contentType: 'application/json', body: '{}' }, broken: null }
const SENDS = { create: ['POST', /sdn\/vnets$/], change: ['PUT', /sdn\/vnets\/staff$/], delete: ['DELETE', /sdn\/vnets\/guest$/], throw: ['DELETE', /sdn\/staged$/], apply: ['POST', /sdn\/apply$/] }

test.describe('looked at, and right', () => {
  for (const [what, [method, url]] of Object.entries(SENDS)) {
    test(`every answer in the dialog "${what}": sent once with a double click; refused is said and can be tried again, not known is said and cannot`, async ({ page }) => {
      test.setTimeout(90_000)
      await start(page)
      if (what !== 'create') await stage(page)
      for (const [name, answer] of [...Object.entries(NO), ...Object.entries(UNKNOWN)]) {
        await test.step(name, async () => {
          await page.evaluate(() => localStorage.clear()) // an apply whose answer was lost is waited for, for 60 s
          let sent = 0
          await page.unrouteAll()
          await page.route(url, (r) => { if (r.request().method() !== method) return r.fallback(); sent++; return answer ? r.fulfill(answer) : r.abort() })
          await page.goto(URL_)
          if (what === 'create') {
            await tabMenu(page, 'sdn-new-vnet')
            await field(page, 'id').fill('other')
            await field(page, 'zone').selectOption('office')
            await field(page, 'tag').fill('71')
          } else if (what === 'change') {
            await menu(page, 'vnet', 'staff', 'sdn-do-edit')
            await expect(field(page, 'tag')).toBeFocused()
            await field(page, 'alias').fill('Desks')
          } else if (what === 'delete') await menu(page, 'vnet', 'guest', 'sdn-do-delete')
          else {
            await openStaged(page)
            await page.getByTestId(`net-${what}`).click()
            await page.getByTestId('net-confirm').fill('acme-lab')
          }
          await ready(page)
          await submit(page).evaluate((b) => { b.click(); b.click() })
          if (Object.hasOwn(NO, name)) {
            await expect(page.locator('[data-testid=net-reason][data-tone=bad]').first()).toContainText('Refused')
            await expect(submit(page)).toHaveCount(1)
          } else {
            await expect(page.locator('dialog[open]').last()).toContainText(/not known/i)
            await expect(submit(page)).toHaveCount(0)
          }
          expect(sent, name).toBe(1)
        })
      }
    })
  }

  test('the bar: on every tab, for a viewer and in a second tab too, and not on the other cluster', async ({ page, context }) => {
    await start(page, { time: 60_000 })
    await stage(page)
    await apply(page)
    await expect(state(page)).toContainText('Applying: SDN')
    const two = await context.newPage()
    const everywhere = async (stop) => {
      for (const tab of ['firewall', 'nodes', 'sdn']) {
        await two.goto(`/c/acme-lab/network/${tab}`)
        await expect(bar(two)).toContainText('No answer: SDN')
        await expect(bar(two)).toContainText('Steps for node2')
        await expect(bar(two).getByTestId('net-stop')).toHaveCount(stop)
      }
      await two.goto('/c/lab2/network/sdn')
      await expect(two.getByRole('navigation', { name: 'Network sections' })).toBeVisible()
      await two.waitForTimeout(1500)
      await expect(bar(two)).toBeHidden()
    }
    await two.goto('/c/acme-lab/network/nodes')
    await expect(bar(two)).toContainText('Applying: SDN') // the watch of the first tab's apply
    await two.route(/acme-lab\/network\/watch$/, (r) => r.fulfill({ json: { watch: lost({ silent: ['node2'] }) }, headers: { date: new Date().toUTCString() } }))
    await everywhere(1)
    await page.request.get(`${LIVE}/__mock/session?role=viewer`)
    await everywhere(0)
  })

  test('what is copied: the steps of every node with its name, every command and every line, as on the screen', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write'])
    await start(page)
    await stage(page)
    await openStaged(page)
    const answer = page.waitForResponse('**/network/sdn/staged')
    await page.getByTestId('net-read-again').click()
    const { recovery } = await (await answer).json()
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-copy-all').click()
    await expect(page.getByText('Copied')).toBeVisible()
    const copied = await page.evaluate(() => navigator.clipboard.readText())
    expect(recovery.map((r) => r.node)).toEqual(['node1', 'node2'])
    for (const { node, steps: list } of recovery) {
      const own = copied.slice(copied.indexOf(`Recovery of ${node}`)).split('\n\nRecovery of')[0]
      const box = page.getByTestId('net-recoveries').locator(`details[data-node=${node}]`)
      await box.locator('summary').click()
      for (const s of list) for (const t of [s.text, s.command, ...s.lines].filter(Boolean)) { expect(own).toContain(t); expect(await box.textContent()).toContain(t) }
    }
  })

  test('30 zones, 200 VNets, 16 nodes: all there, a menu opens and a dialog can be typed in', async ({ page }) => {
    await start(page)
    await readAs(page, (d) => {
      const [z, v, all] = [d.zones.find((x) => x.zone === 'office'), d.vnets.find((x) => x.vnet === 'staff'), Array.from({ length: 16 }, (_, k) => `node${k + 1}`)]
      d.nodes = all.map((node) => ({ node, online: true }))
      d.zones = Array.from({ length: 30 }, (_, k) => ({ ...z, zone: `zone${k}`, nodes: all.map((node) => ({ node, state: 'ok', reason: null })) }))
      d.vnets = Array.from({ length: 200 }, (_, k) => ({ ...v, vnet: `vnet${k}`, running: { ...v.running, zone: `zone${k % 30}`, tag: 100 + k } }))
    })
    await page.reload()
    await expect(page.getByTestId('sdn-vnet')).toHaveCount(200)
    expect(await overflow(page)).toBeLessThanOrEqual(0)
    await menu(page, 'vnet', 'vnet150', 'sdn-do-edit')
    await expect(field(page, 'tag')).toBeFocused()
    const began = Date.now()
    await field(page, 'alias').pressSequentially('0123456789')
    expect(Date.now() - began).toBeLessThan(2000)
  })

  test('the menus with the keyboard: to the last and the first; a choice that is off does nothing and has its reason as its description', async ({ page }) => {
    await start(page)
    const [button, list] = [row(page, 'vnet', 'staff').getByTestId('sdn-menu'), page.getByTestId('sdn-menu-menu')]
    await button.focus()
    await page.keyboard.press('ArrowUp')
    await expect(list.getByTestId('sdn-do-delete')).toBeFocused()
    await expect(list.getByRole('menuitem', { name: 'Delete…' })).toHaveAccessibleDescription(/In use by shop1/)
    await page.keyboard.press('Enter')
    await expect(page.getByTestId('net-dialog')).toHaveCount(0)
    await page.keyboard.press('Home')
    await expect(list.getByTestId('sdn-do-edit')).toBeFocused()
    await page.keyboard.press('Escape')
    await expect(button).toBeFocused()
  })
})

// ---- against the real API, with the simulated Proxmox (e2e/sdn02_real.py) ----

const PYTHON = process.env.PW_PYTHON || (existsSync('api/.venv/bin/python') ? 'api/.venv/bin/python' : null)
const live = base.extend({
  viewport: { width: 1440, height: 1000 },
  baseURL: async ({}, use) => { // eslint-disable-line no-empty-pattern
    const p = spawn(PYTHON, ['e2e/sdn02_real.py', 'dist-pve', '4'], { stdio: ['pipe', 'pipe', 'ignore'] })
    const port = await new Promise((yes, no) => { let out = ''; p.stdout.on('data', (x) => { out += x; const m = /^(\d+)$/m.exec(out); if (m) yes(m[1]) }); p.on('exit', () => no(new Error('the API did not start'))) })
    await use(`http://127.0.0.1:${port}`)
    p.stdin.end()
  },
})
live.describe('the real API', () => {
  live.skip(!PYTHON, 'no Python with the API\'s packages: set PW_PYTHON or make api/.venv')
  const real = async (page, q) => (await page.request.get(`/__real/set?${q}`)).json()
  const open = async (page) => { await page.goto(URL_); await expect(page.getByTestId('sdn-zones')).toBeVisible() }

  live('3: Proxmox answers the apply with an error, and it is in force: the dialog does not go on saying "Refused"', async ({ page }) => {
    live.setTimeout(60_000)
    await open(page)
    await stage(page)
    await real(page, 'half=1')
    await apply(page)
    await expect(bar(page)).toContainText('Applied: SDN', { timeout: 28_000 })
    expect((await real(page, '')).filter(([m, p]) => m === 'PUT' && p.endsWith('/cluster/sdn'))).toHaveLength(1)
    await expect(state(page)).not.toContainText('Refused', { timeout: 1000 })
  })
  live('2b: another type of a zone, staged by somebody else: said before it is applied', async ({ page }) => {
    await open(page)
    await real(page, 'also=type:vlan')
    await real(page, 'also=bridge:vmbr1')
    await openStaged(page)
    const zone = objects(page).locator('[data-object="zone/lab"]')
    await expect(zone).toContainText('vmbr1')
    await expect(page.getByTestId('net-apply')).not.toHaveAttribute('aria-disabled', 'true')
    await expect(zone).toContainText('VLAN', { timeout: 1000 })
  })
  live('10: SNAT is turned off and nothing else: nobody "gets" the address that every node has already', async ({ page }) => {
    await open(page)
    const { data } = await (await page.request.get('/api/v1/clusters/acme-lab/network/sdn')).json()
    const of = data.vnets.flatMap((v) => v.subnets.map((x) => ({ v, x }))).find(({ x }) => x.running?.gateway && x.running.snat)
    await row(page, 'vnet', of.v.vnet).getByTestId('sdn-open-vnet').click()
    await page.getByRole('button', { name: `Subnet ${of.x.cidr}: actions` }).click()
    await page.getByTestId('sdn-do-edit').click()
    await expect(field(page, 'gateway')).toBeFocused()
    await field(page, 'snat').uncheck()
    await expect(page.getByTestId('net-dialog')).toContainText('SNAT')
    await ready(page)
    await expect(page.getByTestId('net-dialog')).not.toContainText(`get the address ${of.x.running.gateway}`, { timeout: 1000 })
  })
  live('4c: nodes that come back: from then on the bar does not say that they do not answer', async ({ page }) => {
    live.setTimeout(60_000)
    await open(page)
    await stage(page)
    await real(page, 'cuts=node2,node3')
    await apply(page)
    await expect(bar(page)).toContainText('No answer: SDN', { timeout: 28_000 })
    const told = page.waitForResponse(async (r) => r.url().endsWith('/network/watch') && (await r.json()).watch?.state === 'no_answer' && !(await r.json()).watch.silent.length)
    await real(page, 'back=1&cuts=')
    await told // the API says that nobody is silent
    await page.waitForTimeout(200)
    expect(await bar(page).textContent()).not.toMatch(/Not every node has answered|do not answer/)
  })
})
