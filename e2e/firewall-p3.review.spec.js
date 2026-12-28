// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 3, independent review of the page: the findings (a number is that of one), all corrected,
// and probes that held from the start.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const stateIs = (page, s) => hook(page, `state=${encodeURIComponent(JSON.stringify(s))}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
async function start(page, { more = [], state = null } = {}) {
  await page.goto('/__mock/session?role=admin')
  await hook(page, 'lab=shared&guard=ok')
  if (state) await stateIs(page, state)
  for (const q of more) await hook(page, q)
  await open(page)
}
async function open(page) {
  await page.goto('/c/acme-lab/network')
  await expect(page.getByTestId('fw-tab')).toBeVisible()
  await expect(page.getByTestId('fw-pending')).toHaveCount(0)
  await expect(page.getByTestId('fw-guests')).toBeVisible()
}
const dialog = (page) => page.getByRole('dialog')
const submit = (page) => page.getByTestId('fw-submit')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const control = (page, name) => page.getByRole('button', { name: `${name}: actions`, exact: true })
const group = (page, name) => page.locator(`[data-testid=fw-group][data-group="${name}"]`)
const aliasRow = (page, name) => page.getByTestId('fw-alias-list').locator('tbody tr').filter({ has: control(page, `Alias ${name}`) })
const DROP = async (page) => { await group(page, 'webservers').getByTestId('fw-add-rule').click(); await page.getByTestId('fw-f-action').selectOption('DROP') }
/** GET /firewall/objects with something changed on its way to the page. */
const objects = (page, change) => page.route('**/firewall/objects', async (r) => { const a = await r.fetch(); const b = await a.json(); change(b.data); await r.fulfill({ response: a, json: b }) })

test.describe('findings', () => {
  test('2: what kept the use of every object from being known is named on the page', async ({ page }) => {
    await page.goto('/__mock/session?role=admin')
    await hook(page, 'lab=shared&guard=ok')
    // as the API answers when one guest's IP sets cannot be read: only /firewall/objects reads them, so only its `errors` say so
    await objects(page, (d) => {
      d.errors = [{ scope: 'guest.ipsets', node: 'node5', vmid: 236, error: 'not_permitted' }]
      for (const o of [...d.groups, ...d.aliases, ...d.ipsets]) {
        o.uses.partial = true
        o.write_blocked = { check: 'usage_unknown', reason: 'It cannot be told who uses it. Not read: the firewall of guest 236 (helpdesk1).', fix: 'Check that in Proxmox and try again, or change it in Proxmox.' }
      }
    })
    await open(page)
    await expect(group(page, 'webservers').getByTestId('fw-why-not')).toHaveText('Use not known')
    await expect(control(page, 'Alias spare')).toHaveAttribute('aria-disabled', 'true')
    // in both, the parts that could not be read and the row "Read only"
    for (const at of ['fw-errors', 'fw-blocked']) await expect(page.getByTestId(at)).toContainText('helpdesk1', { timeout: 2000 })
  })

  test('4: nothing can be added while the use of no name can be told: the buttons are off', async ({ page }) => {
    await start(page, { more: ['dc=unread-guest'] })
    const r = await page.request.post('/api/v1/firewall/check', { headers: { 'X-Overvisor-Intent': '1' }, data: { op: 'ipset_add', digest: (await (await page.request.get('/api/v1/firewall')).json()).data.ipsets[0].digest, name: 'brand-new' } })
    expect((await r.json()).check).toBe('usage_unknown') // whatever the name is
    for (const b of ['fw-add-group', 'fw-add-alias', 'fw-add-ipset']) await expect(page.getByTestId(b)).toHaveAttribute('aria-disabled', 'true', { timeout: 2000 })
  })

  for (const [by, state] of [
    ['a rule of a group that nobody uses', { groupRules: { 'backup-clients': [{ type: 'out', action: 'ACCEPT', enable: true, dest: 'dc/spare' }] } }],
    ['an IP set that nobody uses', { entries: { printers: [{ cidr: 'dc/spare' }] } }],
  ]) {
    test(`3: an alias that ${by} names is not "Not used"`, async ({ page }) => {
      await start(page, { state })
      await expect(aliasRow(page, 'spare').getByTestId('fw-uses')).not.toHaveText('Not used', { timeout: 2000 })
    })
    test(`3: and its Delete is off, as the API refuses it: ${by}`, async ({ page }) => {
      await start(page, { state })
      await control(page, 'Alias spare').click()
      await expect(page.getByTestId('fw-do-delete')).toHaveAttribute('aria-disabled', 'true', { timeout: 2000 })
    })
  }

  test('5: while the cluster firewall is off the dialog does not say that a guest gets no connection now', async ({ page }) => {
    await page.route(/\/firewall$/, async (r) => { const a = await r.fetch(); const b = await a.json(); b.data.cluster.enabled = false; await r.fulfill({ response: a, json: b }) })
    await start(page)
    await expect(page.getByTestId('fw-cluster-off')).toBeVisible()
    await DROP(page)
    await expect(page.locator('tr[data-fact=closed]')).toContainText('once it filters', { timeout: 3000 })
  })

  test('6: a forward rule of a group cannot be turned on or off here: the menu says so', async ({ page }) => {
    await start(page, { state: { groupRules: { webservers: [{ type: 'forward', action: 'ACCEPT', enable: true }] } } })
    await control(page, 'Rule 0 of webservers').click()
    await expect(page.getByTestId('fw-do-edit')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-do-toggle')).toHaveAttribute('aria-disabled', 'true', { timeout: 2000 })
  })
})

test.describe('finding 1', () => {
  /** The firewall is there, who uses what is still being read; then the second read of the firewall ends with `status`. */
  async function second(page, status) {
    let go
    let n = 0
    const wait = new Promise((ok) => { go = ok })
    await page.goto('/__mock/session?role=admin')
    await hook(page, 'lab=shared&guard=ok')
    await page.route('**/firewall/objects', async (r) => { await wait; await r.continue() })
    await page.route(/\/firewall$/, (r) => { n += 1; return n === 1 || status === 200 ? r.continue() : r.fulfill({ status, json: { error: 'cluster_unreachable' } }) })
    await page.goto('/c/acme-lab/network')
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(3)
    const answered = page.waitForResponse((r) => /\/firewall$/.test(new URL(r.url()).pathname))
    go()
    await answered
  }
  test('1: a second read that fails does not take away the firewall that was just read', async ({ page }) => {
    await second(page, 503)
    await page.waitForTimeout(500)
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(3, { timeout: 2000 })
  })
  test('1, the other half: when it does not fail, the page stays and its controls come on', async ({ page }) => {
    await second(page, 200)
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(3)
    await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
  })
})

test.describe('probes that hold', () => {
  test('a double click, and Enter held while it saves and after it, send one write', async ({ page }) => {
    await start(page)
    await page.route('**/firewall/groups/webservers/rules', async (r) => { await new Promise((ok) => { setTimeout(ok, 400) }); await r.continue() })
    await group(page, 'webservers').getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-macro').selectOption('SSH')
    await ready(page)
    await submit(page).dblclick()
    for (let i = 0; i < 40; i += 1) { await page.keyboard.down('Enter'); await page.waitForTimeout(25) }
    await page.keyboard.up('Enter')
    expect(await writes(page)).toHaveLength(1)
  })

  test('Enter held on a move: one write, whatever opens again under it', async ({ page }) => {
    await start(page)
    await control(page, 'Rule 0 of webservers').click()
    await page.getByTestId('fw-do-down').click()
    await ready(page)
    await submit(page).focus()
    for (let i = 0; i < 60; i += 1) { await page.keyboard.down('Enter'); await page.waitForTimeout(25) }
    await page.keyboard.up('Enter')
    expect(await writes(page)).toHaveLength(1)
  })

  test('two tabs: the second, on old rows, does not make the same move or add the same rule again', async ({ page, context }) => {
    await start(page)
    const other = await context.newPage()
    await open(other)
    for (const p of [page, other]) { await control(p, 'Rule 0 of webservers').click(); await p.getByTestId('fw-do-down').click(); await ready(p) }
    await submit(page).click()
    await expect(dialog(page)).toHaveCount(0)
    await submit(other).click()
    await expect(submit(other)).toHaveAccessibleDescription(/Nothing to change/)
    await submit(other).click({ force: true })
    expect(await writes(page)).toHaveLength(1)
    await other.getByTestId('fw-cancel').click()
    for (const p of [page, other]) { await group(p, 'webservers').getByTestId('fw-add-rule').click(); await p.getByTestId('fw-f-macro').selectOption('SSH'); await ready(p) }
    await submit(page).click()
    await expect(dialog(page)).toHaveCount(0)
    await submit(other).click()
    await expect(submit(other)).toHaveAccessibleDescription(/same rule is rule 0 already/)
    expect(await writes(page)).toHaveLength(2)
  })

  test('the digest of an IP set changed: the entry is not deleted on the old one without being asked again', async ({ page }) => {
    await start(page)
    await control(page, 'Entry 10.20.0.68 of suppliers').click()
    await page.getByTestId('fw-do-delete').click()
    await ready(page)
    await stateIs(page, { entries: { suppliers: [{ cidr: '10.20.0.68', nomatch: true }, { cidr: '10.20.5.0/24' }] } })
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toBeVisible()
    await expect(page.locator('tr[data-fact=cidr]')).toContainText('Excluded (nomatch)')
    expect(await writes(page)).toEqual([])
  })

  test('a gateway that gives up, or an answer that is not the API\'s, is never "Saved"', async ({ page }) => {
    await start(page)
    for (const [status, body] of [[504, '<html>Gateway Time-out</html>'], [502, '{"error":"bad gateway"}'], [200, '<html>Sign in</html>'], [200, '{}']]) {
      await page.route('**/firewall/groups/spare', (r) => r.fulfill({ status, body }))
      await control(page, 'Security group spare').click()
      await page.getByTestId('fw-do-edit').click()
      await page.getByTestId('fw-f-comment').fill(`Later ${status} ${body.length}`)
      await ready(page)
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
      await expect(page.getByText(/^Saved:/)).toHaveCount(0)
      await page.getByTestId('fw-cancel').click()
      await page.unroute('**/firewall/groups/spare')
      await open(page)
    }
  })

  test('a name that so far is SDN\'s: which rule, what it means now, and the way out', async ({ page }) => {
    await start(page, { state: { groupRules: { spare: [{ type: 'in', action: 'ACCEPT', enable: true, source: '+vnet1-all' }] } } })
    await page.getByTestId('fw-add-ipset').click()
    await page.getByTestId('fw-f-name').fill('vnet1-all')
    await expect(page.getByTestId('fw-refusal')).toContainText('Name is used')
    await expect(page.getByTestId('fw-refusal-why')).toContainText('rule 0 of security group spare')
    await expect(page.getByTestId('fw-refusal-why')).toContainText('There it means SDN\'s IP set, and would mean the cluster\'s instead.')
    await expect(page.getByTestId('fw-refusal-fix')).toHaveText('Choose another name, or change what uses it first.')
  })

  test('an alias that closes a guest: its own name is typed, also when it gets a new comment with it', async ({ page }) => {
    await start(page, { state: { guestRules: { 251: [{ type: 'in', action: 'DROP', enable: true, source: 'dc/spare' }, { type: 'in', action: 'ACCEPT', enable: true }] } } })
    await control(page, 'Alias spare').click()
    await page.getByTestId('fw-do-edit').click()
    await page.getByTestId('fw-f-cidr').fill('0.0.0.0/0')
    await page.getByTestId('fw-f-comment').fill('All')
    await expect(page.locator('tr[data-fact=closed]')).toContainText('web1')
    await page.getByTestId('fw-confirm').fill('spare')
    await ready(page)
    await submit(page).click()
    await expect(dialog(page)).toHaveCount(0)
    expect((await writes(page)).map((w) => w.body.confirm)).toEqual(['spare'])
  })

  test('writes switched off: one row says why, and every control is off', async ({ page }) => {
    await page.goto('/__mock/session?role=admin-nowrites')
    await hook(page, 'lab=shared&guard=ok')
    await open(page)
    await expect(page.getByTestId('fw-blocked')).toContainText('Writes not configured')
    const all = await page.locator('[data-testid=fw-groups], [data-testid=fw-alias-list], [data-testid=fw-ipset-list]').getByRole('button').evaluateAll((bs) => bs.map((b) => `${b.getAttribute('aria-disabled')} ${b.getAttribute('aria-describedby')}`))
    expect(all.length).toBeGreaterThan(20)
    expect([...new Set(all)]).toEqual(['true fw-blocked'])
  })

  test('names of 64 characters fit in the dialog and on the page at 390 px', async ({ page }) => {
    const long = `a${'b'.repeat(63)}`
    await start(page, { state: { aliases: [{ name: long, cidr: '10.20.0.90', comment: 'c'.repeat(200) }, { name: 'spare', cidr: '10.20.0.81' }], guestRules: { 251: [{ type: 'in', action: 'ACCEPT', enable: true, source: `dc/${long}` }] } } })
    await page.setViewportSize({ width: 390, height: 844 })
    await control(page, `Alias ${long}`).click()
    await page.getByTestId('fw-do-edit').click()
    await page.getByTestId('fw-f-cidr').fill('10.20.0.92')
    await ready(page)
    expect(await page.evaluate(() => [document.documentElement.scrollWidth <= innerWidth, document.querySelector('dialog[open]').scrollWidth <= document.querySelector('dialog[open]').clientWidth])).toEqual([true, true])
  })
})
