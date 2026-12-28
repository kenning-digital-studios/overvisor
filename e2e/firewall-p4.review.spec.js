// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4, independent review of the page: the findings (a number is that of one), all repaired, and probes that held.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const NET = '/c/acme-lab/network'
const API = '/api/v1/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const get = async (page, tail = '') => (await (await page.request.get(`${API}${tail}`)).json()).data
async function open(page) {
  await page.goto(NET)
  await expect(page.getByTestId('fw-tab')).toBeVisible()
  await expect(page.getByTestId('fw-pending')).toHaveCount(0)
  await expect(page.getByTestId('fw-doors-pending')).toHaveCount(0)
}
async function start(page, { more = [], state = null } = {}) {
  await page.goto('/__mock/session?role=admin')
  await hook(page, 'lab=shared&guard=ok')
  if (state) await hook(page, `state=${encodeURIComponent(JSON.stringify(state))}`)
  for (const q of more) await hook(page, q)
  await open(page)
}
const dialog = (page) => page.getByRole('dialog')
const submit = (page) => page.getByTestId('fw-submit')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const saved = async (page) => { await ready(page); await submit(page).click(); await expect(dialog(page)).toHaveCount(0) }
const control = (page, name) => page.getByRole('button', { name: `${name}: actions`, exact: true })
async function pick(page, menu, action) {
  await control(page, menu).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}
const head = (page) => page.getByTestId('fw-watch-head')
const steps = (page) => page.getByTestId('fw-watch-steps')
const cutAll = (page) => page.route('**/api/**', (r) => r.abort())
/** An answer of GET with something changed on its way to the page. */
const change = (page, tail, how) => page.route(new RegExp(`/firewall${tail}$`), async (r) => {
  if (r.request().method() !== 'GET') return r.fallback()
  const res = await r.fetch(), json = await res.json()
  how(json)
  return r.fulfill({ response: res, json })
})
const COMMANDS = ['systemctl stop pve-firewall proxmox-firewall', 'pvecm expected 1', 'systemctl start pve-firewall proxmox-firewall']
const SHUT = { clusterRules: [{ type: 'in', action: 'DROP', enable: true, proto: 'tcp', dport: '22', source: '10.20.9.0/28' }, { type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH', source: '+dc/management' }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '8006', source: 'dc/office' }] }
const LONG = { timeout: 15_000 }

test.describe('findings', () => {
  for (const [width, height] of [[1440, 1000], [390, 844]]) {
    test(`1: the firewall was turned on, nothing answers any more, and the page is loaded again: the steps are there, ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height })
      await start(page, { more: ['enabled=off'] })
      await pick(page, 'Cluster', 'enable')
      await page.getByTestId('fw-confirm').fill('acme-lab')
      await saved(page)
      await expect(head(page)).toContainText('Checking the last change')
      await cutAll(page)
      await expect(steps(page)).toBeVisible(LONG)
      await page.reload()
      await expect(page.getByTestId('network-page')).toBeVisible()
      await expect(steps(page).locator('code')).toHaveText(COMMANDS, LONG)
    })
  }

  for (const [name, action, change_] of [['deleted', 'delete', null], ['changed', 'edit', (p) => p.getByTestId('fw-f-dport').fill('8007')]]) {
    test(`2: a rule was ${name} and nothing answers any more: the steps say what the rule was`, async ({ page }) => {
      await start(page, { state: { clusterRules: [{ type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH' }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '9155', source: '10.20.9.0/28' }] } })
      await pick(page, 'Rule 1 of the cluster', action)
      await change_?.(page)
      await saved(page)
      await cutAll(page)
      await expect(steps(page)).toBeVisible(LONG)
      await expect(steps(page)).toContainText('9155')
    })
  }

  test('3: "Turn on" shows no OK before the check has answered', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await hook(page, `state=${encodeURIComponent(JSON.stringify(SHUT))}`) // changed in Proxmox since the page was read
    await page.route('**/firewall/check', () => {}) // no answer yet
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-facts')).toContainText('Checking…')
    await expect(page.getByTestId('fw-doors-after').locator('[data-tone="good"]')).toHaveCount(0, { timeout: 2000 })
  })
  test('3: "Turn on" that was refused for another reason than a door shows no OK from the page\'s older answer', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await hook(page, `state=${encodeURIComponent(JSON.stringify(SHUT))}`)
    await hook(page, 'moving=1')
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-refusal')).toContainText('HA is moving')
    await expect(page.getByTestId('fw-doors-after').locator('[data-tone="good"]')).toHaveCount(0, { timeout: 2000 })
  })

  test('4: Access to nodes from an older answer has no green', async ({ page }) => {
    await start(page)
    await page.route('**/firewall/doors', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 595 } }))
    await pick(page, 'Rule 3 of the cluster', 'delete')
    await saved(page)
    await expect(page.getByTestId('fw-access').getByTestId('fw-refresh-failed')).toBeVisible()
    await expect(page.getByTestId('fw-doors').locator('[data-tone="good"]')).toHaveCount(0, { timeout: 2000 })
  })
  test('4: turning it on had no answer and nothing can be read: the page does not say that the firewall is off', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await ready(page)
    await page.route('**/firewall/enable', async (r) => { await r.fetch(); await r.abort() })
    await page.route(/\/firewall(\/objects|\/doors|\/guests)?$/, (r) => r.abort())
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    expect((await get(page)).cluster.enabled).toBe(true)
    await page.getByTestId('fw-cancel').click()
    await expect(page.getByTestId('fw-blocked')).toContainText('Not known whether it was saved')
    await expect(page.getByTestId('fw-cluster-off')).toHaveCount(0, { timeout: 2000 })
  })

  test('5: a node has joined since the page was read, and its door is shut: it is in the table of the refusal', async ({ page }) => {
    await change(page, '/doors', (j) => { for (const k of ['live', 'on']) j.data[k] = j.data[k].filter((r) => r.node !== 'node3') })
    await start(page, { more: ['serves=node3', 'enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-refusal')).toContainText('storage that the node serves')
    await expect(page.getByTestId('fw-doors-after')).toContainText('Blocked', { timeout: 2000 })
  })

  test('6: the way back has begun and nothing was tried yet: the page does not say that it cannot be done', async ({ page }) => {
    // app/fwwatch.py, `run`: two bad looks in a row make it undo_waiting, with detail null and no steps; `undo` looks again and only then sends the opposite, or says that it cannot
    await change(page, '/watch', (j) => { if (j.data.watch) Object.assign(j.data.watch, { detail: null, steps: [] }) })
    await start(page, { more: ['watch=undo_waiting'] })
    await expect(head(page)).toContainText('After a new rule 0 of the cluster')
    await expect(head(page)).not.toContainText('cannot be taken back', { timeout: 2000 })
  })
  test('6: the change is not there any more: that is not "Change not taken back" in red', async ({ page }) => {
    // app/fwwatch.py, `undo`: state changed, without steps
    await change(page, '/watch', (j) => { if (j.data.watch) Object.assign(j.data.watch, { detail: 'After a new rule 0 of the cluster: node4 is offline. The change is not there any more, so there is nothing to take back.', steps: [] }) })
    await start(page, { more: ['watch=changed'] })
    await expect(head(page)).toContainText('The change is not there any more')
    await expect(head(page).locator('[data-tone="bad"]')).toHaveCount(0, { timeout: 2000 })
  })

  test('7: the check has passed and then nothing answers: no green "All nodes answer" stays', async ({ page }) => {
    await page.clock.install()
    await start(page, { more: ['watch=running', 'watch=passed'] })
    await expect(head(page)).toContainText('Last change checked')
    await cutAll(page)
    for (let i = 0; i < 40; i++) await page.clock.runFor(15_000)
    await expect(head(page).locator('[data-tone="good"]')).toHaveCount(0, { timeout: 2000 })
  })

  test('8: turning it off is there while the API has only an older state after an unknown outcome', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-cluster-rule').click()
    await page.getByTestId('fw-f-comment').fill('Once')
    await ready(page)
    await page.route('**/firewall/rules', async (r) => { await r.fetch(); await r.abort() })
    await change(page, '', (j) => { j.stale = true })
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await page.getByTestId('fw-cancel').click()
    await expect(control(page, 'Rule 0 of the cluster')).toHaveAttribute('aria-disabled', 'true')
    await expect(control(page, 'Cluster')).not.toHaveAttribute('aria-disabled', 'true', { timeout: 2000 })
  })

  test('9: "Turn on" says what lets each check pass (5.7)', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-facts')).toContainText('6 guests')
    await expect(page.getByTestId('fw-doors-after').locator('tr[data-node="node1"] td[data-check="corosync"]')).toContainText(/Proxmox's own rule|rule \d/i, { timeout: 2000 })
  })
  test('9: "Turn on" says that connection tracking starts on the nodes (5.7)', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-facts')).toContainText('6 guests')
    await expect(page.getByTestId('fw-dialog')).toContainText(/connection tracking/i, { timeout: 2000 })
  })

  test('10: on a phone the reason of a refused "Turn on" is in sight', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await start(page, { state: SHUT, more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await expect(page.getByTestId('fw-refusal')).toBeInViewport({ timeout: 2000 })
  })

  // e2e/mock-fw04.mjs says something else than the API (compared by script with app/ on the same requests)
  test('11: the mock ends a check with the API\'s words when the firewall is turned off', async ({ page }) => {
    await start(page, { more: ['watch=running', 'watch=superseded'] })
    expect((await get(page, '/watch')).watch.detail).toBe('The cluster\'s firewall was turned off meanwhile, so there is nothing to take back.')
  })
  test('11: the mock does not say that Overvisor reaches the nodes while the guard does not know its address', async ({ page }) => {
    await start(page, { more: ['guard=unset'] })
    const d = await get(page, '/doors')
    expect(d.write_blocked.reason).toContain('does not know its own addresses')
    expect(d.live.filter((r) => r.check === 'console' && r.node !== 'node5').map((r) => r.verdict)).toEqual(['unknown', 'unknown', 'unknown', 'unknown'])
  })
  test('11: the mock says without admin_sources that what the nodes use cannot be changed', async ({ page }) => {
    await start(page, { more: ['admins=unset'] })
    expect((await get(page, '/objects')).ipsets.find((s) => s.name === 'management').write_blocked).toMatchObject({ check: 'guard_not_set' })
  })
})

test.describe('held', () => {
  test('the steps on a phone: copied word for word, with no request but the page\'s own questions', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await ready(page)
    await cutAll(page)
    await submit(page).click()
    const box = page.getByTestId('fw-dialog-silent')
    await expect(box).toBeVisible(LONG)
    for (const [i, c] of COMMANDS.entries()) {
      await box.getByTestId('fw-step-copy').nth(i).click()
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(c)
    }
    await page.getByTestId('fw-cancel').click()
    await expect(steps(page).locator('code')).toHaveText(COMMANDS)
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0)
  })
  test('two tabs: while the check of the one runs, a dialog that is open in the other saves nothing, and afterwards the same rule is not made twice', async ({ page, context }) => {
    await start(page)
    const other = await context.newPage()
    await open(other)
    for (const p of [page, other]) { await p.getByTestId('fw-add-cluster-rule').click(); await p.getByTestId('fw-f-comment').fill('Both'); await ready(p) }
    await saved(page)
    await submit(other).click({ force: true })
    await expect(other.getByTestId('fw-refusal')).toBeVisible()
    expect(await writes(page)).toHaveLength(1)
    await hook(page, 'watch=passed')
    await expect(head(other)).toContainText('Last change checked', { timeout: 20_000 })
    await expect(submit(other)).toHaveAttribute('aria-disabled', 'true')
    await submit(other).click({ force: true })
    expect(await writes(page)).toHaveLength(1)
  })
  test('Back while it saves, and forward again: one write, and nothing can be sent until it has ended', async ({ page }) => {
    await page.goto('/__mock/session?role=admin')
    await start(page)
    await page.getByRole('link', { name: 'SDN', exact: true }).click()
    await page.getByRole('link', { name: 'Firewall', exact: true }).first().click()
    await expect(page.getByTestId('fw-add-cluster-rule')).not.toHaveAttribute('aria-disabled', 'true')
    await page.getByTestId('fw-add-cluster-rule').click()
    await page.getByTestId('fw-f-comment').fill('Back')
    await ready(page)
    let go
    await page.route('**/firewall/rules', async (r) => { const res = await r.fetch(); await new Promise((ok) => { go = ok }); await r.fulfill({ response: res }) })
    await submit(page).click()
    await expect.poll(() => !!go).toBe(true)
    await page.goBack()
    await page.goForward()
    await expect(page.getByTestId('fw-tab')).toBeVisible()
    await expect(dialog(page)).toHaveCount(0)
    await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true') // the check runs
    go()
    await expect(head(page)).toContainText('Checking the last change')
    expect(await writes(page)).toHaveLength(1)
  })
  test('Enter held down on "Turn on": one write', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await ready(page)
    await page.getByTestId('fw-confirm').focus()
    for (let i = 0; i < 8; i++) await page.keyboard.press('Enter')
    await expect(dialog(page)).toHaveCount(0)
    expect(await writes(page)).toHaveLength(1)
  })
  for (const more of [['admins=unset'], ['silent=1'], ['moving=1'], ['watch=running'], ['watch=undo_waiting'], ['guard=unset'], ['serves=node3']]) {
    test(`turning it off is possible with ${more[0]}`, async ({ page }) => {
      await start(page, { more })
      await pick(page, 'Cluster', 'enable')
      await expect(dialog(page)).toContainText('Turn off the firewall')
      await page.getByTestId('fw-confirm').fill('acme-lab')
      await saved(page)
      expect((await writes(page)).at(-1).body).toMatchObject({ enable: false, confirm: 'acme-lab' })
      expect((await get(page)).cluster.enabled).toBe(false)
    })
  }
  test('blocked is red and never "Unknown", unknown never red, in the table', async ({ page }) => {
    const tones = (id) => page.getByTestId(id).locator('[data-testid=fw-chip]:visible').evaluateAll((all) => all.map((e) => [e.textContent.replace(/:.*/, ''), e.dataset.tone]))
    const right = { OK: 'good', Blocked: 'bad', Unknown: 'unknown' }
    await change(page, '/doors', (j) => { for (const k of ['live', 'on']) j.data[k].forEach((r, i) => { if (i % 3) Object.assign(r, { verdict: i % 3 === 1 ? 'blocked' : 'unknown', detail: `D${i}.` }) }) })
    await start(page)
    const all = await tones('fw-doors')
    expect(all.length).toBeGreaterThan(40)
    for (const [label, tone] of all) expect(tone).toBe(right[label])
    expect(new Set(all.map(([l]) => l)).size).toBe(3)
  })
  for (const theme of ['light', 'dark']) {
    test(`axe on the open dialog of turning it on, and guests are links, 390 px, ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 })
      await setTheme(page, theme)
      await start(page, { more: ['enabled=off'] })
      await pick(page, 'Cluster', 'enable')
      await expect(page.getByTestId('fw-facts').getByRole('link', { name: 'queue1' })).toHaveCount(2)
      await page.evaluate(() => Promise.allSettled(document.getAnimations().map((a) => a.finished)))
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
    })
  }
  test('policy_in changed elsewhere while the dialog is open: 409, and the values are read again', async ({ page }) => {
    await start(page)
    await pick(page, 'Cluster', 'policy')
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await ready(page)
    const digest = (await get(page)).cluster.options.digest
    await page.request.put(`${API}/options`, { headers: { 'X-Overvisor-Intent': '1' }, data: { digest, policy_in: 'REJECT' } })
    await hook(page, 'watch=none')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toBeVisible()
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toHaveLength(1)
  })
})

test.describe('last round: one address in clusters.json does not answer', () => {
  test('while the firewall is off, a change of policy_in is saved, and turning it on is refused', async ({ page }) => {
    await start(page, { more: ['enabled=off', 'silent=1'] })
    await pick(page, 'Cluster', 'policy')
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await saved(page)
    expect((await writes(page)).at(-1).body).toMatchObject({ policy_in: 'REJECT' })
    await pick(page, 'Cluster', 'enable')
    await expect(dialog(page)).toContainText('do not answer: 10.20.0.24:8006')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toHaveLength(1)
  })
  test('while it is on, the same change is refused', async ({ page }) => {
    await start(page, { more: ['silent=1'] })
    await pick(page, 'Cluster', 'policy')
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await expect(dialog(page)).toContainText('do not answer: 10.20.0.24:8006')
    expect(await writes(page)).toHaveLength(0)
  })
})
