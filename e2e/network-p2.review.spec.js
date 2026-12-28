// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2, independent review of the page. Each test says what should be;
// a number is that of a finding. All ten are repaired, so none has the mark of an expected failure any more.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { expect, test as base } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const URL_ = '/c/acme-lab/network/nodes?node=node4'
const test = base.extend({ baseURL: async ({}, use) => use(LIVE), viewport: { width: 1440, height: 1000 } }) // eslint-disable-line no-empty-pattern

const hook = async (page, q) => { const r = await page.request.get(`${LIVE}/__mock/network02?${q}`); expect(r.ok()).toBe(true); return r.json() }
const row = (page, iface, node = 'node4') => page.locator(`[data-testid=net-iface][data-node="${node}"][data-iface="${iface}"]`)
const head = (page, node = 'node4') => page.locator(`[data-testid=net-node][data-node="${node}"]`)
const field = (page, k) => page.getByTestId(`net-f-${k}`)
const submit = (page) => page.getByTestId('net-submit')
const bar = (page) => page.getByTestId('net-watch')
const state = (page) => page.getByTestId('net-confirm-state')
const applies = async (page) => (await hook(page, '')).writes.filter((w) => w.route === 'POST apply').length

async function start(page, { role = 'admin', q = 'on=1', url = URL_ } = {}) {
  await page.request.get(`${LIVE}/__mock/session?role=${role}`)
  if (q) await hook(page, q)
  await page.goto(url)
  await expect(page.locator('[data-testid=net-table], [data-testid=net-cards]')).toBeVisible()
}
async function openStaged(page, node = 'node4') {
  await head(page, node).getByTestId('net-node-menu').click()
  await page.getByTestId('net-do-staged').click()
  await expect(page.getByTestId('net-staged-panel')).toBeVisible()
}
async function apply(page) {
  await openStaged(page)
  await page.getByTestId('net-apply').click()
  await page.getByTestId('net-confirm').fill('node4')
  await submit(page).click()
}
async function closeAll(page) {
  await page.getByTestId('net-cancel').click()
  await page.getByTestId('panel-close').click()
}
/** Answers of the watch as the API gives them, `later` seconds from now by its clock. */
const clockOn = (page, later) => page.route('**/network/watch', async (r) => {
  const got = await r.fetch()
  await r.fulfill({ response: got, headers: { ...got.headers(), date: new Date(Date.now() + later * 1000).toUTCString() } })
})

test.describe('an old answer as the new one', () => {
  for (const [first, word] of [['applied', 'Applied: node4'], ['failed', 'Failed: node4']]) {
    test(`1: the answer of an apply is lost before it was carried out: the dialog does not say how the one before it ended (${first})`, async ({ page }) => {
      await start(page, { q: `on=1&time=200&elsewhere=node4${first === 'failed' ? '&apply=failed' : ''}` })
      await apply(page)
      await expect(state(page)).toContainText(word)
      await closeAll(page)
      await hook(page, 'elsewhere=node4&apply=lost-before')
      await page.reload()
      await expect(row(page, 'vmbr1')).toHaveAttribute('data-staged', 'changed')
      await apply(page)
      await expect(page.getByTestId('net-apply-dialog')).toHaveAttribute('data-sent', 'unknown')
      await page.waitForTimeout(3000) // the watch is asked again in that time
      expect(await applies(page)).toBe(2)
      await expect(state(page)).toContainText('Sent, not known: node4')
      await expect(state(page)).not.toContainText(word)
    })
  }

  test('1b: an apply whose answer was lost is waited for, also when the API has not begun it yet', async ({ page }) => {
    await start(page, { q: 'on=1&elsewhere=node4&apply=lost-before' })
    await apply(page)
    await expect(page.getByTestId('net-apply-dialog')).toHaveAttribute('data-sent', 'unknown')
    await closeAll(page)
    await page.waitForTimeout(2500)
    await expect(bar(page)).toContainText('Sent, not known: node4', { timeout: 1000 })
  })

  test('2: of two reads of what is staged, the one that was asked last counts', async ({ page }) => {
    await start(page, { q: 'on=1&elsewhere=node4' })
    await openStaged(page)
    let n = 0
    await page.route('**/network/node4/staged', async (r) => {
      const [mine, got] = [++n, await r.fetch()]
      if (mine === 1) await new Promise((yes) => setTimeout(yes, 2000)) // read first, answered last
      await r.fulfill({ response: got })
    })
    const read = page.waitForResponse('**/network/node4/staged')
    await page.getByTestId('net-read-again').click()
    await expect.poll(() => n).toBe(1)
    await page.waitForTimeout(300)
    await hook(page, 'elsewhere=node4')
    await page.getByTestId('net-read-again').click()
    await read
    await expect(page.getByTestId('net-diff')).toContainText('mtu 1700')
    await page.waitForTimeout(2500)
    await expect(page.getByTestId('net-diff')).toContainText('mtu 1700', { timeout: 1000 })
  })

  test('5: the open panel shows the difference that the page behind it has read', async ({ page }) => {
    await page.clock.install()
    await start(page, { q: 'on=1&elsewhere=node4' })
    await openStaged(page)
    await expect(page.getByTestId('net-diff')).toContainText('mtu 1600')
    await hook(page, 'elsewhere=node4')
    await page.clock.fastForward(31_000) // the page reads every 30 s
    await expect(row(page, 'vmbr1')).toContainText('staged: 1700')
    await expect(page.getByTestId('net-diff')).toContainText('mtu 1700', { timeout: 2000 })
  })

  test('4: a dialog that stays open after "Applied" goes on saying it', async ({ page }) => {
    await page.clock.install()
    await start(page, { q: 'on=1&time=200&elsewhere=node4' })
    await apply(page)
    await expect(state(page)).toContainText('Applied: node4')
    await clockOn(page, 180)
    const asked = page.waitForResponse('**/network/watch')
    await page.clock.fastForward(16_000) // asked every 15 s now
    await asked
    await page.waitForTimeout(300)
    await expect(state(page)).toContainText('Applied: node4', { timeout: 1000 })
  })
})

test.describe('the steps', () => {
  test('3: after "Stop waiting" they are still there when the page is loaded again and nothing answers', async ({ page }) => {
    await start(page, { q: 'on=1&time=100&apply=no_answer&elsewhere=node4' })
    await hook(page, 'apply_from=node4')
    await page.reload()
    await page.getByTestId('net-stop').click()
    await page.getByTestId('net-confirm').fill('node4')
    await submit(page).click()
    await expect(bar(page)).toContainText('Not waited for: node4')
    await page.route('**/network/watch', (r) => r.abort())
    await page.reload()
    await expect(bar(page).getByTestId('net-recovery')).toBeVisible({ timeout: 6000 })
  })
})

test.describe('is it true', () => {
  test('6: a viewer is not told that only Proxmox applies, where an admin can apply here', async ({ page }) => {
    await start(page, { role: 'viewer', q: 'on=1&elsewhere=node4' })
    await head(page).getByTestId('net-pending').click()
    await expect(page.getByTestId('net-diff')).toBeVisible()
    await expect(page.getByTestId('net-panel')).not.toContainText('Applied only from Proxmox.')
  })
  test('7: "has not answered since" is not later than the apply that cut the node off', async ({ page }) => {
    const at = Date.parse('2026-10-05T10:00:00Z') / 1000
    await page.route('**/network/watch', (r) => r.fulfill({ json: { watch: { node: 'node4', state: 'no_answer', started: at, since: at + 62, by: 'admin@acme.example', detail: null, recovery: [] } }, headers: { date: new Date((at + 90) * 1000).toUTCString() } }))
    await start(page)
    await expect(bar(page)).toContainText('No answer: node4')
    await expect(bar(page)).toContainText('10:00:00')
  })
  test('10: a session that has ended says "sign in again", not what was wrong with the token', async ({ page }) => {
    await start(page)
    await page.route('**/network/node4/check', (r) => r.fulfill({ status: 401, json: { error: 'unauthenticated', detail: 'malformed token' } }))
    await row(page, 'vmbr1').getByTestId('net-menu').click()
    await page.getByTestId('net-do-edit').click()
    await field(page, 'mtu').fill('1400')
    await expect(page.getByTestId('net-reason')).toContainText('Not checked')
    await expect(page.getByTestId('net-reason')).toContainText('sign in again', { timeout: 1000 })
  })
})

test.describe('small', () => {
  test.use({ viewport: { width: 390, height: 844 } })
  test('8: "see above" is said only when the reason is on the screen', async ({ page }) => {
    await start(page)
    await head(page).getByTestId('net-node-menu').click()
    await page.getByTestId('net-new-vlan').click()
    await field(page, 'raw_device').selectOption('bond0')
    await field(page, 'id').fill('77')
    const reason = page.locator('[data-testid=net-reason][data-tone=bad]').first()
    await expect(reason).toBeAttached()
    if ((await page.getByTestId('net-submit-reason').textContent()).includes('see above')) await expect(reason).toBeInViewport({ timeout: 1000 })
  })
  test('9: a node with a long name does not make the page wider than the phone', async ({ page }) => {
    await page.route(/\/network$/, async (r) => {
      const got = await r.fetch()
      const b = await got.json()
      b.data.nodes = b.data.nodes.map((n) => (n.node === 'node4' ? { ...n, node: 'virtualisation-host-in-the-second-building-rack-04-acme' } : n))
      await r.fulfill({ response: got, json: b })
    })
    await start(page, { url: '/c/acme-lab/network/nodes' })
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0)
  })
})

test.describe('looked at, and right', () => {
  test('a double click sends once, for a change and for an apply', async ({ page }) => {
    await start(page, { q: 'on=1&time=60000' })
    await row(page, 'vmbr1').getByTestId('net-menu').click()
    await page.getByTestId('net-do-edit').click()
    await expect(page.getByRole('dialog', { name: 'Edit vmbr1 on node4' })).toBeVisible()
    await field(page, 'mtu').fill('1400')
    await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
    await submit(page).evaluate((b) => { b.click(); b.click() })
    await expect(row(page, 'vmbr1')).toHaveAttribute('data-staged', 'changed')
    await openStaged(page)
    await page.getByTestId('net-apply').click()
    await expect(page.getByRole('dialog', { name: 'Apply the staged changes of node4' })).toBeVisible()
    await page.getByTestId('net-confirm').fill('node4')
    await submit(page).evaluate((b) => { b.click(); b.click() })
    await expect(state(page)).toContainText('Applying: node4')
    expect((await hook(page, '')).writes.map((w) => w.route)).toEqual(['PUT interfaces/x', 'POST apply'])
  })

  test('an hour with the apply dialog open, and the page read again while the name is typed: only the difference on the screen can be sent', async ({ page }) => {
    await page.clock.install()
    await start(page, { q: 'on=1&elsewhere=node4' })
    await openStaged(page)
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('nod')
    await hook(page, 'elsewhere=node4')
    await page.clock.fastForward('01:00:00')
    await expect(row(page, 'vmbr1')).toContainText('staged: 1700')
    await expect(page.getByTestId('net-confirm')).toHaveValue('nod')
    await expect(page.getByTestId('net-apply-dialog').getByTestId('net-diff')).toContainText('mtu 1600')
    await page.getByTestId('net-confirm').fill('node4')
    await submit(page).click()
    await expect(state(page)).toContainText('Changed in the meantime.')
    expect(await applies(page)).toBe(0)
  })

  test('a second tab and the other cluster: the bar is in every tab of this cluster, and in none of the other', async ({ page, context }) => {
    await start(page, { q: 'on=1&time=60000&elsewhere=node4' })
    await apply(page)
    await expect(state(page)).toContainText('Applying: node4')
    const two = await context.newPage()
    for (const tab of ['firewall', 'nodes', 'sdn']) {
      await two.goto(`/c/acme-lab/network/${tab}`)
      await expect(bar(two)).toContainText('Applying: node4')
    }
    await two.goto('/c/lab2/network/nodes')
    await expect(two.getByTestId('net-tab')).toBeVisible()
    await expect(bar(two)).toBeHidden()
  })

  test('the menus with the keyboard: to the last and the first, a choice that is off does nothing', async ({ page }) => {
    await start(page)
    const [button, menu] = [row(page, 'vmbr0').getByTestId('net-menu'), page.getByTestId('net-menu-menu')]
    await button.focus()
    await page.keyboard.press('ArrowUp')
    await expect(menu.getByTestId('net-do-delete')).toBeFocused()
    await page.keyboard.press('Home')
    await expect(menu.getByTestId('net-do-edit')).toBeFocused()
    await expect(menu.getByRole('menuitem', { name: 'Edit…' })).toHaveAccessibleDescription(/it has a gateway/)
    await page.keyboard.press('Enter')
    await expect(page.getByTestId('net-dialog')).toHaveCount(0)
    await page.keyboard.press('Escape')
    await expect(button).toBeFocused()
  })
})

// ---- against the real API, what e2e/network-real.spec.js leaves out ----

const PYTHON = process.env.PW_PYTHON || (existsSync('api/.venv/bin/python') ? 'api/.venv/bin/python' : null)
const live = base.extend({
  viewport: { width: 1440, height: 1000 },
  baseURL: async ({}, use) => { // eslint-disable-line no-empty-pattern
    const p = spawn(PYTHON, ['e2e/net02_real.py', 'dist-pve'], { stdio: ['pipe', 'pipe', 'inherit'] })
    const port = await new Promise((yes, no) => { let out = ''; p.stdout.on('data', (x) => { out += x; const m = /^(\d+)$/m.exec(out); if (m) yes(m[1]) }); p.on('exit', () => no(new Error('the API did not start'))) })
    await use(`http://127.0.0.1:${port}`)
    p.stdin.end()
  },
})
live.describe('the real API', () => {
  live.skip(!PYTHON, 'no Python with the API\'s packages: set PW_PYTHON or make api/.venv')
  const real = async (page, q) => (await page.request.get(`/__real/set?${q}`)).json()
  const open3 = async (page) => {
    await page.goto('/c/acme-lab/network/nodes?node=node3')
    await head(page, 'node3').getByTestId('net-node-menu').click()
    await page.getByTestId('net-new-vlan').click()
    await field(page, 'raw_device').selectOption('eno5')
    await field(page, 'id').fill('40')
    await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
  }

  live('somebody else was faster: said, read again, and then it can be staged', async ({ page }) => {
    await open3(page)
    await real(page, 'quicker=node3')
    await submit(page).click()
    await expect(page.getByTestId('net-changed')).toContainText('The values below are the current ones, with your changes.')
    await expect(field(page, 'id')).toHaveValue('40')
    expect(await real(page, '')).toEqual([])
    await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
    await submit(page).click()
    await expect(row(page, 'eno5.40', 'node3')).toHaveAttribute('data-staged', 'new')
    expect(await real(page, '')).toHaveLength(1)
  })

  live('the answer of Proxmox is lost, for a change and for an apply: not known, sent once, and the apply is watched', async ({ page }) => {
    await open3(page)
    await real(page, 'lose=done')
    await submit(page).click()
    await expect(page.getByTestId('net-ended')).toContainText('It is not known whether this was staged.')
    await page.getByTestId('net-cancel').click()
    await expect(row(page, 'eno5.40', 'node3')).toHaveAttribute('data-staged', 'new')
    await openStaged(page, 'node3')
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('node3')
    await submit(page).click()
    await expect(page.getByTestId('net-apply-dialog')).toHaveAttribute('data-sent', 'unknown')
    await expect(state(page)).toContainText('Applying: node3')
    expect((await real(page, '')).map(([m]) => m)).toEqual(['POST', 'PUT'])
  })

  live('a viewer: the page, the reason, and the bar of somebody else\'s apply', async ({ page, context, baseURL }) => {
    await open3(page)
    await submit(page).click()
    await expect(row(page, 'eno5.40', 'node3')).toHaveAttribute('data-staged', 'new')
    await openStaged(page, 'node3')
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('node3')
    await submit(page).click()
    await expect(state(page)).toContainText('Applying: node3')
    await context.addCookies([{ name: 'role', value: 'viewer', url: baseURL }])
    await page.goto('/c/acme-lab/network/nodes?node=node3')
    await expect(bar(page)).toContainText('Applying: node3')
    await expect(head(page, 'node3').getByTestId('net-read-only')).toContainText('Needs overvisor-admins')
    await expect(page.getByTestId('net-menu')).toHaveCount(0)
  })
})
