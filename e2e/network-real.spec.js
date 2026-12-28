// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: the page against the real overvisor-api, with the simulated Proxmox of the API's own tests (e2e/net02_real.py); and the mock that the other browser tests
// use (e2e/mock-net02.mjs) against the same API: every answer must have the same status, the same fields and the same `error`.
// It needs a Python with the API's test packages: PW_PYTHON, or api/.venv. Without either these tests are skipped.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { expect, test as base } from './helpers'

const MOCK = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const PYTHON = process.env.PW_PYTHON || (existsSync('api/.venv/bin/python') ? 'api/.venv/bin/python' : null)
base.skip(!PYTHON, 'no Python with the API\'s packages: set PW_PYTHON or make api/.venv')

/** An API of its own for each test. `patience`: s that a node may be silent before it counts as cut off. */
const test = base.extend({
  patience: [null, { option: true }],
  real: async ({ patience }, use) => {
    const p = spawn(PYTHON, ['e2e/net02_real.py', 'dist-pve', ...(patience ? [String(patience)] : [])], { stdio: ['pipe', 'pipe', 'pipe'] })
    let out = '', err = ''
    p.stderr.on('data', (x) => { err += x })
    const port = await new Promise((yes, no) => {
      p.stdout.on('data', (x) => { out += x; const m = /^(\d+)$/m.exec(out); if (m) yes(m[1]) })
      p.on('error', no)
      p.on('exit', () => no(new Error(`the API did not start: ${err}`)))
    })
    await use(`http://127.0.0.1:${port}`)
    p.stdin.end()
  },
  baseURL: async ({ real }, use) => use(real),
})
test.use({ viewport: { width: 1440, height: 1000 } })

const told = async (page, q = '') => (await page.request.get(`/__real/set?${q}`)).json()
const row = (page, iface) => page.locator(`[data-testid=net-iface][data-node=node3][data-iface="${iface}"]`)
const field = (page, k) => page.getByTestId(`net-f-${k}`)
const submit = (page) => page.getByTestId('net-submit')
async function nodeMenu(page, item) {
  await page.locator('[data-testid=net-node][data-node=node3]').getByTestId('net-node-menu').click()
  await page.getByTestId('net-node-menu-menu').getByTestId(item).click()
}
async function vlan40(page) {
  await nodeMenu(page, 'net-new-vlan')
  await field(page, 'raw_device').selectOption('eno5')
  await field(page, 'id').fill('40')
  await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
}
async function stage(page) {
  await nodeMenu(page, 'net-new-vlan')
  await field(page, 'raw_device').selectOption('eno5')
  await field(page, 'id').fill('40')
  await field(page, 'cidr').fill('10.20.40.23/24')
  await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
  await submit(page).click()
  await expect(page.getByTestId('net-dialog')).toHaveCount(0)
  await expect(row(page, 'eno5.40')).toHaveAttribute('data-staged', 'new')
}
async function confirm(page, kind) {
  await page.getByTestId(`net-${kind}`).click()
  await page.getByTestId('net-confirm').fill('node3')
  await submit(page).click()
}

test('a VLAN: refused where it must be, staged, thrown away, staged again, applied, and the node answers', async ({ page }) => {
  await page.goto('/c/acme-lab/network/nodes?node=node3')
  await nodeMenu(page, 'net-new-vlan')
  await field(page, 'raw_device').selectOption('bond0')
  await field(page, 'id').fill('40')
  await expect(page.locator('[data-testid=net-reason][data-code=carries]').first()).toContainText('Needed, or not known.')
  await field(page, 'raw_device').selectOption('eno5')
  await field(page, 'cidr').fill('10.20.40.0/24')
  await expect(page.getByTestId('fw-field-error')).toContainText('a host\'s address with its prefix')
  await page.getByTestId('net-cancel').click()

  await stage(page)
  await nodeMenu(page, 'net-do-staged')
  await expect(page.getByTestId('net-diff')).toContainText('+iface eno5.40 inet static')
  await expect(page.getByTestId('net-reason')).toHaveText(['OKNothing refuses an apply.'])
  await confirm(page, 'throw')
  await expect(page.getByTestId('net-nothing')).toBeVisible()
  await page.getByTestId('panel-close').click()
  await expect(row(page, 'eno5.40')).toHaveCount(0)

  await stage(page)
  await nodeMenu(page, 'net-do-staged')
  await page.getByTestId('net-apply').click()
  await expect(page.getByTestId('net-recovery-lines')).toContainText('+iface eno5.40 inet static')
  await page.getByTestId('net-confirm').fill('node3')
  await submit(page).click()
  const state = page.getByTestId('net-confirm-state')
  await expect(state).toContainText('Applying: node3')
  await expect(state).toContainText('Applied: node3', { timeout: 25_000 }) // three rounds of 2 s after the end of the task; the dialog is still there
  await page.getByTestId('net-cancel').click()
  await page.getByTestId('panel-close').click()
  await expect(page.getByTestId('net-watch')).toContainText('node3 answers, and nothing is staged any more.')
  await expect(row(page, 'eno5.40')).toBeVisible()
  await expect(row(page, 'eno5.40')).not.toHaveAttribute('data-staged')
  expect((await told(page)).map(([m, p]) => `${m} ${p}`)).toEqual(['POST /nodes/node3/network', 'DELETE /nodes/node3/network', 'POST /nodes/node3/network', 'PUT /nodes/node3/network'])
})

test('a bridge on a VLAN: made, applied, taken away again', async ({ page }) => {
  await page.goto('/c/acme-lab/network/nodes?node=node3')
  await vlan40(page)
  await submit(page).click()
  await expect(row(page, 'eno5.40')).toHaveAttribute('data-staged', 'new')
  await nodeMenu(page, 'net-new-bridge')
  await field(page, 'ports').locator('[data-iface="eno5.40"]').getByRole('checkbox').check()
  await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
  const name = await field(page, 'iface').inputValue()
  await submit(page).click()
  await expect(row(page, name)).toHaveAttribute('data-staged', 'new')
  await nodeMenu(page, 'net-do-staged')
  await expect(page.getByTestId('net-staged-panel')).toBeVisible()
  await expect(page.locator('[data-testid=net-reason][data-tone=bad]')).toHaveCount(0)
  await confirm(page, 'apply')
  await expect(page.getByTestId('net-confirm-state')).toContainText('Applied: node3', { timeout: 25_000 })
  await page.getByTestId('net-cancel').click()
  await page.getByTestId('panel-close').click()
  await row(page, name).getByTestId('net-menu').click()
  await page.getByTestId('net-do-delete').click()
  await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
  await submit(page).click()
  await expect(row(page, name)).toHaveAttribute('data-staged', 'removed')
})

test('the task of an apply ends with an error: "Failed" with its last lines, and the steps stay, also when the page is loaded again and nothing answers', async ({ page }) => {
  await page.goto('/c/acme-lab/network/nodes?node=node3')
  await stage(page)
  await nodeMenu(page, 'net-do-staged')
  await told(page, `exit=${encodeURIComponent("command 'ifreload -a' failed: exit code 1")}`)
  await confirm(page, 'apply')
  const state = page.getByTestId('net-confirm-state')
  await expect(state).toContainText('Failed: node3', { timeout: 25_000 })
  await expect(state).toContainText('ifreload -a')
  await expect(state).toContainText('it failed')
  await page.route('**/network/watch', (r) => r.abort())
  await page.reload()
  await expect(page.getByTestId('net-watch').getByTestId('net-recovery')).toBeVisible({ timeout: 8000 })
})

test('something else is staged than was sent, and a record of the last apply that cannot be read: said in the words of the page', async ({ page }) => {
  await page.goto('/c/acme-lab/network/nodes?node=node3')
  await vlan40(page)
  await told(page, 'after=node3')
  await submit(page).click()
  await expect(page.getByTestId('net-ended')).toContainText('Something else is staged than was sent.')
  await expect(page.getByTestId('net-reason').first()).toContainText('Differs')
  await page.getByTestId('net-cancel').click()
  await told(page, 'broken=1')
  await page.reload()
  await expect(page.getByTestId('net-watch')).toContainText('The last apply is not known')
  await expect(page.getByTestId('net-watch')).toContainText('net-watch')
  await row(page, 'vmbr2').getByTestId('net-menu').click()
  await expect(page.getByTestId('net-do-edit').getByTestId('menu-item-reason')).toHaveText('The record of the last apply cannot be read')
})

test.describe('cut off', () => {
  test.use({ patience: 5 })
  test('no answer in red with the steps, no node can be changed, and it is applied when the node comes back', async ({ page }) => {
    await page.goto('/c/acme-lab/network/nodes?node=node3')
    await stage(page)
    await nodeMenu(page, 'net-do-staged')
    await told(page, 'cuts_off=1')
    await confirm(page, 'apply')
    await expect(page.getByTestId('net-confirm-state')).toContainText('No answer: node3', { timeout: 25_000 })
    await page.getByTestId('net-cancel').click()
    await page.getByTestId('panel-close').click()
    await page.goto('/c/acme-lab/network/nodes?node=node1')
    const bar = page.getByTestId('net-watch')
    await expect(bar).toContainText('No answer: node3')
    await expect(bar.getByTestId('net-recovery-lines')).toContainText('+iface eno5.40 inet static')
    await page.locator('[data-testid=net-iface][data-node=node1][data-iface=vmbr2]').getByTestId('net-menu').click()
    await expect(page.getByTestId('net-do-edit').getByTestId('menu-item-reason')).toHaveText('Waiting for node3 after an apply')
    await page.keyboard.press('Escape')
    await told(page, 'back=1&cuts_off=0')
    await expect(bar).toContainText('Applied: node3', { timeout: 25_000 })
  })

  test('stop waiting for a node that stays dead', async ({ page, request }) => {
    const there = await request.post('/api/v1/clusters/acme-lab/network/watch/end', { data: { confirm: 'node3' }, headers: { 'x-overvisor-intent': '1' } })
    test.skip([404, 405].includes(there.status()), 'this API has no POST /network/watch/end yet (the fix round of the API)')
    await page.goto('/c/acme-lab/network/nodes?node=node3')
    await stage(page)
    await nodeMenu(page, 'net-do-staged')
    await told(page, 'cuts_off=1')
    await confirm(page, 'apply')
    await expect(page.getByTestId('net-confirm-state')).toContainText('No answer: node3', { timeout: 25_000 })
    await page.getByTestId('net-cancel').click()
    await page.getByTestId('panel-close').click()
    await page.getByTestId('net-stop').click()
    await page.getByTestId('net-confirm').fill('node3')
    await submit(page).click()
    await expect(page.getByTestId('net-watch')).toContainText('Not waited for: node3')
    await expect(page.getByTestId('net-watch').getByTestId('net-recovery')).toBeVisible()
  })
})

// ---- the mock against the API ----

/** The fields of an answer and the kind of each value. A list counts by its first entry. */
const shape = (v) => (Array.isArray(v) ? [v.length ? shape(v[0]) : null] : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, shape(v[k])])) : v === null ? null : typeof v)
/** Where two shapes differ; "not set" fits everything. */
const differ = (a, b, at = '') => (a === null || b === null ? [] : typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b) ? (a === b ? [] : [`${at}: ${JSON.stringify(a)} and ${JSON.stringify(b)}`])
  : [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => (!Object.hasOwn(a, k) || !Object.hasOwn(b, k) ? [`${at}.${k}: only in the ${Object.hasOwn(a, k) ? 'API' : 'mock'}`] : differ(a[k], b[k], `${at}.${k}`))))

test('the mock answers as the API does: status, fields and error of every route', async ({ page, real }) => {
  const COMMON = { mtu: null, autostart: true, comment: null, cidr: null, cidr6: null }
  // the same story on both: `free` a card that nothing uses, `needed` one that carries the management address
  const sides = [{ url: real, node: 'node3', other: 'node1', free: 'eno5', needed: 'bond0', empty: 'vmbr2' }, { url: MOCK, node: 'node4', other: 'node1', free: 'ens2f1', needed: 'bond0', empty: 'vmbr1' }]
  await page.request.get(`${MOCK}/__mock/session?role=admin`)
  await page.request.get(`${MOCK}/__mock/network02?on=1&time=60000`)
  const story = async (s) => {
    const said = {}
    const ask = async (name, method, path, data) => {
      const r = await page.request.fetch(`${s.url}/api/v1/clusters/acme-lab/network${path}`, { method, data, headers: { 'x-overvisor-intent': '1', origin: s.url } })
      const body = await r.json()
      said[name] = { status: r.status(), error: body.error ?? null, codes: (body.refused ?? []).map((x) => x.code).slice(0, 1), body }
      return body
    }
    const digest = async () => (await ask('the page', 'GET', '')).data.nodes.find((n) => n.node === s.node).edit.digest
    const vlan = (more = {}) => ({ type: 'vlan', values: { ...COMMON, raw_device: s.free, id: 40, ...more } })
    const bridge = { type: 'bridge', iface: s.empty, values: { ...COMMON, ports: [], vlan_aware: false, vids: null } }
    const at = `/${s.node}`
    let d = await digest()
    await ask('watch, nothing', 'GET', '/watch')
    await ask('staged, nothing', 'GET', `${at}/staged`)
    await ask('check, fine', 'POST', `${at}/check`, { digest: d, op: 'create', ...vlan() })
    await ask('check, refused', 'POST', `${at}/check`, { digest: d, op: 'create', ...vlan({ raw_device: s.needed }) })
    await ask('check, exists', 'POST', `${at}/check`, { digest: d, op: 'create', ...bridge })
    await ask('check, a change', 'POST', `${at}/check`, { digest: d, op: 'change', ...bridge, values: { ...bridge.values, mtu: 1400 } })
    await ask('check, a deletion', 'POST', `${at}/check`, { digest: d, op: 'delete', type: 'bridge', iface: s.empty, values: null })
    await ask('check, wrong values', 'POST', `${at}/check`, { digest: d, op: 'create', ...vlan({ cidr: '10.20.40.0/24' }) })
    await ask('check, not there', 'POST', `${at}/check`, { digest: d, op: 'delete', iface: 'eno99' })
    await ask('check, changed', 'POST', `${at}/check`, { digest: '0'.repeat(64), op: 'create', ...vlan() })
    await ask('unknown field', 'POST', `${at}/interfaces`, { digest: d, ...vlan(), node: 'x' })
    await ask('unknown node', 'POST', '/nodex/check', { digest: d, op: 'delete', iface: 'eno5' })
    await ask('write, refused', 'POST', `${at}/interfaces`, { digest: d, ...vlan({ raw_device: s.needed }) })
    await ask('write, changed', 'DELETE', `${at}/interfaces/${s.empty}`, { digest: '0'.repeat(64) })
    await ask('throw away, nothing', 'DELETE', `${at}/staged`, { digest: d, confirm: s.node })
    await ask('apply, nothing', 'POST', `${at}/apply`, { digest: d, confirm: s.node })
    await ask('a new one', 'POST', `${at}/interfaces`, { digest: d, ...vlan() })
    d = await digest()
    await ask('check, a bridge on a VLAN', 'POST', `${at}/check`, { digest: d, op: 'create', type: 'bridge', iface: 'vmbr9', values: { ...bridge.values, ports: [`${s.free}.40`] } })
    await ask('check, a bond on a VLAN', 'POST', `${at}/check`, { digest: d, op: 'create', type: 'bond', iface: 'bond9', values: { ...COMMON, slaves: [`${s.free}.40`], mode: 'active-backup', hash: null, primary: null } })
    await ask('a change', 'PUT', `${at}/interfaces/${s.free}.40`, { digest: d, values: { ...vlan().values, mtu: 1400 } })
    d = await digest()
    await ask('a deletion', 'DELETE', `${at}/interfaces/${s.empty}`, { digest: d })
    d = await digest()
    await ask('staged', 'GET', `${at}/staged`)
    await ask('the name', 'POST', `${at}/apply`, { digest: d, confirm: 'x' })
    await ask('apply, changed', 'POST', `${at}/apply`, { digest: '0'.repeat(64), confirm: s.node })
    await ask('throw away', 'DELETE', `${at}/staged`, { digest: d, confirm: s.node })
    d = await digest()
    await ask('a new one again', 'POST', `${at}/interfaces`, { digest: d, ...vlan() })
    d = await digest()
    await ask('apply', 'POST', `${at}/apply`, { digest: d, confirm: s.node })
    await ask('watch, running', 'GET', '/watch')
    await ask('busy', 'POST', `/${s.other}/interfaces`, { digest: d, ...vlan() })
    await ask('the page, busy', 'GET', '')
    return said
  }
  const [api, mock] = [await story(sides[0]), await story(sides[1])]
  expect(Object.keys(api).length).toBeGreaterThan(25)
  for (const name of Object.keys(api)) {
    const [a, m] = [api[name], mock[name]]
    expect.soft([a.status, a.error, a.codes], `${name}: ${JSON.stringify(a.body).slice(0, 300)} | ${JSON.stringify(m.body).slice(0, 300)}`).toEqual([m.status, m.error, m.codes])
    // of a page: only what phase 2 added; the rest is compared by api/tests/test_net01_ui_cases.py
    const part = (b) => (b.data ? b.data.nodes.map((n) => ({ edit: n.edit, interfaces: n.interfaces.map((i) => ({ edit: i.edit })) })) : b)
    const strip = (b) => (b.errors ? { ...b, errors: Object.keys(b.errors).sort().join() } : part(b)) // the fields that are wrong, by name
    expect.soft(differ(shape(strip(a.body)), shape(strip(m.body))), name).toEqual([])
    if (a.body.errors) expect.soft(Object.keys(m.body.errors), name).toEqual(Object.keys(a.body.errors))
    if (name.startsWith('check, ') || name.includes('changed') || name === 'the name') for (const k of ['before', 'after']) expect.soft(Object.keys(m.body[k] ?? {}).sort(), `${name}: ${k}`).toEqual(Object.keys(a.body[k] ?? {}).sort())
  }
  expect(api['the page, busy'].body.data.nodes.every((n) => n.edit.can === false && n.interfaces.every((i) => i.edit.can === false))).toBe(true)
})
