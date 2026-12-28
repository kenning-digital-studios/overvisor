// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: the page against the real overvisor-api, with the simulated Proxmox of the API's own tests (e2e/sdn02_real.py); and the mock that the other browser tests
// use (e2e/mock-sdn02.mjs) against the same API: every answer must have the same status, the same fields and the same `error`.
// It needs a Python with the API's test packages: PW_PYTHON, or api/.venv. Without either these tests are skipped.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { expect, test as base } from './helpers'

const MOCK = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const PYTHON = process.env.PW_PYTHON || (existsSync('api/.venv/bin/python') ? 'api/.venv/bin/python' : null)
base.skip(!PYTHON, 'no Python with the API\'s packages: set PW_PYTHON or make api/.venv')

/** An API of its own for each test. `patience`: s that a node may be silent before it counts as cut off, and that a zone has to work in. */
const test = base.extend({
  patience: [null, { option: true }],
  real: async ({ patience }, use) => {
    const p = spawn(PYTHON, ['e2e/sdn02_real.py', 'dist-pve', ...(patience ? [String(patience)] : [])], { stdio: ['pipe', 'pipe', 'pipe'] })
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
const calls = async (page) => (await told(page)).map(([m, p]) => `${m} ${p.replace('/cluster/sdn', '') || '/'}`).filter((c) => !c.endsWith('/lock'))
const row = (page, kind, name) => page.locator(`[data-testid=sdn-${kind}][data-name="${name}"]`)
const field = (page, k) => page.getByTestId(`net-f-${k}`)
const submit = (page) => page.getByTestId('net-submit')
const reason = (page, code) => page.locator(`[data-testid=net-reason][data-code=${code}]`)
const nodeLine = (page, node) => page.getByTestId('net-staged-panel').locator(`details[data-node="${node}"][data-changes]`)
const bar = (page) => page.getByTestId('net-watch')
async function tabMenu(page, item) {
  await page.getByTestId('sdn-tab-menu').click()
  await page.getByTestId('sdn-tab-menu-menu').getByTestId(item).click()
}
async function menu(page, kind, name, item) {
  await row(page, kind, name).getByTestId('sdn-menu').click()
  await page.getByTestId('sdn-menu-menu').getByTestId(item).click()
}
async function start(page) {
  await page.goto('/c/acme-lab/network/sdn')
  await expect(page.getByTestId('sdn-zones')).toBeVisible()
}
const send = async (page) => { await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true'); await submit(page).click() }
async function guest(page, tag = '70') {
  await tabMenu(page, 'sdn-new-vnet')
  await field(page, 'id').fill('guest')
  await field(page, 'zone').selectOption('office')
  await field(page, 'tag').fill(tag)
}
async function stage(page) {
  await guest(page)
  await send(page)
  await expect(page.getByTestId('net-dialog')).toHaveCount(0)
  await expect(row(page, 'vnet', 'guest')).toHaveAttribute('data-state', 'new')
}
async function confirm(page, kind) {
  await page.getByTestId(`net-${kind}`).click()
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
}
async function apply(page) { await tabMenu(page, 'sdn-do-staged'); await confirm(page, 'apply') }
async function away(page) { await page.getByTestId('net-cancel').click(); await page.getByTestId('panel-close').click() }

test('a VNet: refused where it must be, staged, thrown away, staged again, applied, and every node answers', async ({ page }) => {
  await start(page)
  await guest(page, '10')
  await expect(reason(page, 'tag_taken').first()).toContainText('VLAN in use.')
  await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
  await field(page, 'tag').fill('70')
  await field(page, 'alias').fill('Guest wifi (west)')
  await send(page)
  await expect(row(page, 'vnet', 'guest')).toHaveAttribute('data-state', 'new')

  await tabMenu(page, 'sdn-do-staged')
  await expect(page.locator('[data-object="vnet/guest"]')).toContainText('Guest wifi (west)')
  await expect(nodeLine(page, 'node1')).toContainText('Changes')
  await expect(nodeLine(page, 'node3')).toContainText('No change') // the zone is not there
  await nodeLine(page, 'node1').locator('summary').click()
  await expect(nodeLine(page, 'node1').getByTestId('net-diff')).toContainText('bridge_ports vmbr1.70')
  await expect(page.locator('[data-testid=net-reason][data-tone=bad]')).toHaveCount(0)
  await confirm(page, 'throw')
  await expect(page.getByTestId('net-nothing')).toBeVisible()
  await page.getByTestId('panel-close').click()
  await expect(row(page, 'vnet', 'guest')).toHaveCount(0)

  await stage(page)
  await tabMenu(page, 'sdn-do-staged')
  await page.getByTestId('net-apply').click()
  await expect(page.getByTestId('net-recoveries').locator('details')).toHaveCount(2)
  await page.getByTestId('net-recoveries').locator('details[data-node=node1] > summary').click()
  await expect(page.getByTestId('net-recoveries').getByTestId('net-recovery-lines').first()).toContainText('+iface guest')
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
  const state = page.getByTestId('net-confirm-state')
  await expect(state).toContainText('Applying: SDN')
  await expect(state).toContainText('Applied: SDN', { timeout: 25_000 }) // three rounds of 2 s after the end of the tasks
  await away(page)
  await expect(bar(page)).toContainText('Every node answers, nothing waits any more, and every zone runs.')
  await expect(row(page, 'vnet', 'guest')).not.toHaveAttribute('data-state')
  expect(await calls(page)).toEqual(['POST /vnets', 'POST /rollback', 'POST /vnets', 'PUT /'])
})

test('a zone, a subnet and its change: what Proxmox\'s dry run leaves out is said, what is not sent stays, and what waits to be deleted cannot be changed', async ({ page }) => {
  await start(page)
  await tabMenu(page, 'sdn-new-zone')
  await field(page, 'id').fill('campus')
  await field(page, 'type').selectOption('qinq')
  await field(page, 'bridge').fill('vmbr1')
  await field(page, 'tag').fill('300')
  await send(page)
  await expect(row(page, 'zone', 'campus')).toHaveAttribute('data-state', 'new')
  await tabMenu(page, 'sdn-new-subnet')
  await field(page, 'vnet').selectOption('apps')
  await field(page, 'cidr').fill('10.20.61.0/24')
  await field(page, 'gateway').fill('10.20.62.1')
  await expect(page.getByTestId('fw-field-error')).toHaveText('a host\'s address in 10.20.61.0/24')
  await field(page, 'gateway').fill('10.20.61.1')
  await expect(reason(page, 'forwarding')).toBeVisible()
  await send(page)
  await expect(page.getByTestId('net-dialog')).toHaveCount(0)
  await tabMenu(page, 'sdn-do-staged')
  await expect(reason(page, 'not_in_dry_run')).toHaveCount(1) // one row for all nodes with the same number of lines
  await expect(reason(page, 'not_in_dry_run')).toContainText('on each of node1, node2, node3 that Proxmox\'s dry run does not show')
  await expect(page.getByTestId('net-apply')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('panel-close').click()
  await row(page, 'vnet', 'apps').getByTestId('sdn-open-vnet').click()
  await page.getByRole('button', { name: 'Subnet 10.20.50.0/24: actions' }).click()
  await page.getByTestId('sdn-do-edit').click()
  await field(page, 'snat').uncheck()
  await expect(page.getByTestId('sdn-keeps')).toHaveText('Stays as it is: DHCP range')
  await send(page)
  await expect(page.getByTestId('net-dialog')).toHaveCount(0)
  await page.getByRole('button', { name: 'Subnet 10.20.61.0/24: actions' }).click()
  await page.getByTestId('sdn-do-delete').click()
  await send(page)
  await expect(page.getByTestId('sdn-subnet')).toHaveCount(1)
  await page.getByRole('button', { name: 'Subnet 10.20.50.0/24: actions' }).click()
  await page.getByTestId('sdn-do-delete').click()
  await expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('sdn-keeps')).toHaveCount(0) // nothing stays of what goes
  await send(page)
  await expect(page.getByTestId('net-dialog')).toHaveCount(0)
  await page.getByRole('button', { name: 'Subnet 10.20.50.0/24: actions' }).click()
  await expect(page.getByTestId('sdn-do-edit').getByTestId('menu-item-reason')).toHaveText('It waits to be deleted.')
  await page.keyboard.press('Escape')
  await page.getByTestId('panel-close').click()
  await tabMenu(page, 'sdn-do-staged')
  await nodeLine(page, 'node3').locator('summary').click()
  await expect(nodeLine(page, 'node3').getByTestId('sdn-beside')).toContainText('- iface apps: address 10.20.50.1/24')
  await expect(reason(page, 'not_in_dry_run').first()).toBeVisible()
  // the range goes with the subnet: it does not wait, and keeps nothing back
  await expect(page.getByTestId('sdn-also')).toHaveCount(0)
  await expect(page.getByTestId('net-apply')).not.toHaveAttribute('aria-disabled', 'true')
})

test('the lock, lost answers and somebody else at the same moment: said in the words of the page, and nothing is sent twice', async ({ page }) => {
  await start(page)
  await told(page, 'lock=1')
  await guest(page)
  await send(page)
  await expect(reason(page, 'locked')).toContainText('SDN is locked.')
  await expect(reason(page, 'locked')).toContainText('sdn configuration is already locked')
  await told(page, 'lock=0&fail=POST:/lock:403')
  await page.getByTestId('net-check-again').click()
  await send(page)
  await expect(reason(page, 'sdn_privilege')).toContainText('--sdn-config')
  await told(page, 'fail=POST:/vnets:500')
  await page.getByTestId('net-check-again').click()
  await send(page)
  await expect(reason(page, 'pve_refused')).toContainText('Proxmox refused it.')
  await told(page, 'fail=POST:/vnets:done')
  await page.getByTestId('net-check-again').click()
  await send(page)
  await expect(page.getByTestId('net-ended')).toContainText('It is not known whether this was staged.')
  await expect(submit(page)).toHaveCount(0)
  await page.getByTestId('net-cancel').click()
  await expect(row(page, 'vnet', 'guest')).toHaveAttribute('data-state', 'new') // it was
  await menu(page, 'vnet', 'guest', 'sdn-do-edit')
  await field(page, 'tag').fill('71')
  await told(page, 'meanwhile=1')
  await send(page)
  await expect(page.getByTestId('net-changed')).toBeVisible() // of a change Proxmox itself says no: its file is another one
  await page.getByTestId('net-cancel').click()
  await tabMenu(page, 'sdn-new-vnet')
  await field(page, 'id').fill('other')
  await field(page, 'zone').selectOption('office')
  await field(page, 'tag').fill('72')
  await told(page, 'meanwhile=1&fail=DELETE:/lock:500,500,500')
  await send(page)
  await expect(page.getByTestId('net-ended')).toContainText('Something else is staged than was sent.')
  await expect(page.getByText('Overvisor still holds Proxmox\'s lock on SDN and could not release it').first()).toBeVisible() // also when the write itself went wrong
  expect(await calls(page)).toEqual(['POST /vnets', 'POST /vnets', 'PUT /vnets/guest', 'POST /vnets'])
})

test('a node that is off: nothing can be changed, and what waits can still be looked at and thrown away', async ({ page }) => {
  await start(page)
  await stage(page)
  await told(page, 'offline=node3')
  await page.waitForTimeout(5500) // the API keeps the state of the nodes for 5 s
  await page.reload()
  await page.getByTestId('sdn-tab-menu').click()
  await expect(page.getByTestId('sdn-new-vnet').getByTestId('menu-item-reason')).toHaveText('node3 is offline. Every node must be online.')
  await expect(page.getByTestId('sdn-waiting')).not.toContainText('Applied only from Proxmox')
  await page.getByTestId('sdn-do-staged').click()
  await expect(reason(page, 'node_offline').first()).toBeVisible()
  await expect(nodeLine(page, 'node3')).toContainText('Not read')
  await expect(page.getByTestId('net-apply')).toHaveAttribute('aria-disabled', 'true')
  await confirm(page, 'throw')
  await expect(page.getByTestId('net-nothing')).toBeVisible()
})

test('the answer to the apply is lost: it is not sent again, and followed all the same', async ({ page }) => {
  await start(page)
  await stage(page)
  await told(page, 'fail=PUT:/sdn:done')
  await apply(page)
  await expect(page.getByTestId('net-confirm-state')).toContainText('Applied: SDN', { timeout: 28_000 }) // the task is not known: 10 s are waited for it
  expect((await calls(page)).filter((c) => c === 'PUT /')).toHaveLength(1)
})

test('Proxmox answers the apply with an error: nothing done, it can be tried again; done all the same, it is watched and not sent twice', async ({ page }) => {
  await start(page)
  await stage(page)
  await told(page, 'fail=PUT:/sdn:500')
  await apply(page)
  await expect(reason(page, 'pve_refused')).toContainText('Proxmox refused it.')
  await expect(bar(page)).toHaveText('') // nothing is watched
  await told(page, 'half=1')
  await send(page)
  await expect(bar(page)).toContainText('SDN') // the page asks at once, and not with the next round
  await expect(submit(page)).toHaveCount(0) // it went out: nothing to send again, and the dialog says how it goes
  await expect(page.getByTestId('net-confirm-state')).toContainText(/(Applying|Applied): SDN/)
  await expect(page.getByTestId('net-confirm-state')).not.toContainText('Refused')
  await away(page)
  await expect(bar(page)).toContainText('Applied: SDN', { timeout: 28_000 })
  expect((await calls(page)).filter((c) => c === 'PUT /')).toHaveLength(2)
})

test('a viewer sees SDN and can change nothing', async ({ page, real }) => {
  await page.context().addCookies([{ name: 'role', value: 'viewer', url: real }])
  await start(page)
  await expect(row(page, 'vnet', 'staff')).toBeVisible()
  await expect(page.getByTestId('sdn-read-only')).toContainText('Needs overvisor-admins')
  await expect(page.getByTestId('sdn-tab-menu')).toHaveCount(0)
  await expect(page.getByTestId('sdn-menu')).toHaveCount(0)
  expect(await calls(page)).toEqual([])
})

test('a way that goes silent between the dialog and the apply: nothing is sent, and it is named; looked at again, it goes along', async ({ page }) => {
  await start(page)
  await stage(page)
  await tabMenu(page, 'sdn-do-staged')
  await page.getByTestId('net-apply').click()
  await told(page, 'mute=node3')
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
  await expect(reason(page, 'changed')).toContainText('10.20.0.23:8006 does not answer any more for node1, node2, node3')
  expect((await calls(page)).filter((c) => c === 'PUT /')).toEqual([])
  await page.getByTestId('net-cancel').click()
  await page.getByTestId('net-read-again').click()
  await expect(reason(page, 'way_silent')).toBeVisible()
  await page.getByTestId('net-apply').click()
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
  await expect(page.getByTestId('net-confirm-state')).toContainText('Applied: SDN', { timeout: 28_000 })
})

test('a way that is silent already: said before the apply and after it, and the node is not said to be cut off', async ({ page }) => {
  await start(page)
  await stage(page)
  await told(page, 'mute=node3')
  await tabMenu(page, 'sdn-do-staged')
  await expect(reason(page, 'way_silent')).toContainText('the address of node3, does not answer now already')
  await page.getByTestId('net-apply').click()
  await expect(page.getByTestId('net-apply-dialog').locator('[data-code=way_silent]')).toBeVisible()
  await page.getByTestId('net-confirm').fill('acme-lab')
  await submit(page).click()
  await expect(page.getByTestId('net-confirm-state')).toContainText('Applied: SDN', { timeout: 28_000 })
  await expect(page.getByTestId('net-confirm-state')).toContainText('the address of node3, does not answer now already')
})

test('a lock that Overvisor cannot release: on the page with its command until it is gone', async ({ page }) => {
  await start(page)
  await told(page, 'fail=DELETE:/lock:500,500,500')
  await stage(page)
  await expect(page.getByTestId('sdn-lock')).toContainText('pvesh delete /cluster/sdn/lock --force 1')
  await told(page, 'fail=DELETE:/lock:500')
  await row(page, 'vnet', 'guest').getByTestId('sdn-menu').click()
  await expect(page.getByTestId('sdn-do-delete').getByTestId('menu-item-reason')).toHaveText('Overvisor still holds Proxmox\'s lock on SDN')
  await page.keyboard.press('Escape')
  await tabMenu(page, 'sdn-do-staged')
  await confirm(page, 'throw')
  await expect(reason(page, 'locked')).toContainText('Nothing was changed.')
  await send(page) // the lock goes with the next try
  await expect(page.getByTestId('net-nothing')).toBeVisible()
  await page.getByTestId('panel-close').click()
  await expect(row(page, 'vnet', 'guest')).toHaveCount(0)
  await expect(page.getByTestId('sdn-lock')).toHaveCount(0)
})

test.describe('afterwards', () => {
  test.use({ patience: 4 })
  test('nodes that do not answer: named in red with the steps of each; it is applied when they come back', async ({ page }) => {
    await start(page)
    await stage(page)
    await told(page, 'cuts=node2,node3')
    await apply(page)
    await expect(page.getByTestId('net-confirm-state')).toContainText('No answer: SDN', { timeout: 25_000 })
    await away(page)
    await expect(bar(page)).toContainText('node2, node3 have not answered')
    await bar(page).locator('details[data-node=node2] > summary').click()
    await expect(bar(page).locator('details[data-node=node2]').getByTestId('net-recovery-lines')).toContainText('+iface guest')
    await page.getByTestId('sdn-tab-menu').click()
    await expect(page.getByTestId('sdn-new-zone').getByTestId('menu-item-reason')).toHaveText('Waiting for every node after an apply of SDN')
    await page.keyboard.press('Escape')
    await told(page, 'back=1&cuts=')
    await expect(bar(page)).toContainText('Applied: SDN', { timeout: 25_000 })
  })

  test('the waiting can be stopped with the name of the cluster, and SDN can be changed again', async ({ page }) => {
    await start(page)
    await stage(page)
    await told(page, 'cuts=node2')
    await apply(page)
    await expect(page.getByTestId('net-confirm-state')).toContainText('No answer: SDN', { timeout: 25_000 })
    await away(page)
    await page.getByTestId('net-stop').click()
    await page.getByTestId('net-confirm').fill('node2')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.getByTestId('net-confirm').fill('acme-lab')
    await submit(page).click()
    await expect(bar(page)).toContainText('Not waited for: SDN')
    await page.getByTestId('sdn-tab-menu').click()
    await expect(page.getByTestId('sdn-new-zone')).not.toHaveAttribute('aria-disabled', 'true')
  })

  test('a zone that had an error before the apply and was not touched: applied, and the zone is named', async ({ page }) => {
    await start(page)
    await told(page, `bad=${encodeURIComponent('lab:node2:missing vmbr9')}`)
    await stage(page)
    await tabMenu(page, 'sdn-do-staged')
    await expect(reason(page, 'zone_error')).toContainText('The zone lab has an error on node2 now, and is not touched.')
    await confirm(page, 'apply')
    await expect(page.getByTestId('net-confirm-state')).toContainText('Applied: SDN', { timeout: 28_000 })
    await away(page)
    await expect(bar(page)).toContainText('Every node answers, and nothing waits any more. The zone lab still has an error on node2, as before. Every other zone runs.')
  })

  test('a zone that does not work is "Failed", with node and reason, and the steps stay', async ({ page }) => {
    await start(page)
    await stage(page)
    await tabMenu(page, 'sdn-do-staged')
    await expect(page.getByTestId('net-apply')).not.toHaveAttribute('aria-disabled', 'true')
    await told(page, `bad=${encodeURIComponent('office:node2:missing vmbr9')}`)
    await page.getByTestId('net-apply').click()
    await page.getByTestId('net-confirm').fill('acme-lab')
    await submit(page).click()
    await expect(page.getByTestId('net-confirm-state')).toContainText('Failed: SDN', { timeout: 28_000 })
    await expect(page.getByTestId('net-confirm-state')).toContainText('missing vmbr9')
    await away(page)
    await expect(bar(page).getByTestId('net-recoveries')).toBeVisible()
  })
})

// ---- the mock against the API ----

/** The fields of an answer and the kind of each value. A list counts by its first entry. */
const shape = (v) => (Array.isArray(v) ? [v.length ? shape(v[0]) : null] : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, shape(v[k])])) : v === null ? null : typeof v)
/** Where two shapes differ; "not set" fits everything. */
const differ = (a, b, at = '') => (a === null || b === null ? [] : typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b) ? (a === b ? [] : [`${at}: ${JSON.stringify(a)} and ${JSON.stringify(b)}`])
  : [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => (!Object.hasOwn(a, k) || !Object.hasOwn(b, k) ? [`${at}.${k}: only in the ${Object.hasOwn(a, k) ? 'API' : 'mock'}`] : differ(a[k], b[k], `${at}.${k}`))))

/** Of a page: what both clusters have. The settings of the other zones and VNets are the example's own. */
const common = (b) => (b.data?.zones ? { ...b, data: { ...b.data, zones: b.data.zones.filter((z) => z.zone === 'office'), vnets: b.data.vnets.filter((v) => ['apps', 'staff'].includes(v.vnet)), staged_nodes: null, errors: null } } : b)
function compare(api, mock) {
  for (const name of Object.keys(api)) {
    const [a, m] = [api[name], mock[name]]
    const both = `${name}: ${JSON.stringify(a.body).slice(0, 400)} | ${JSON.stringify(m.body).slice(0, 400)}`
    expect.soft([a.status, a.error, a.codes, a.warns], both).toEqual([m.status, m.error, m.codes, m.warns])
    if (name === 'a node, busy') continue // of the Nodes tab: network-real.spec.js
    const of = (b) => shape(b.errors ? { ...b, errors: null } : common(b))
    expect.soft(differ(of(a.body), of(m.body)), both).toEqual([])
    if (a.body.errors) expect.soft(Object.keys(m.body.errors ?? {}).sort(), both).toEqual(Object.keys(a.body.errors).sort())
    if (name.startsWith('check, ')) for (const k of ['before', 'after']) expect.soft(Object.keys(m.body[k] ?? {}).sort(), `${name}: ${k}`).toEqual(Object.keys(a.body[k] ?? {}).sort())
    for (const [x, y] of [[a.body, m.body], [a.body.data?.edit, m.body.data?.edit]]) if (x) expect.soft([x.lock_left, x.lock_command, x.command], `${name}: the lock`).toEqual([y.lock_left, y.lock_command, y.command])
    const menus = (b) => [b.data?.edit?.code, ...['office', 'fabric'].map((z) => b.data?.zones?.find((x) => x.zone === z)?.edit), ...['staff', 'apps', 'guest'].map((v) => b.data?.vnets?.find((x) => x.vnet === v)?.edit)].map((e) => (e && typeof e === 'object' ? [e.can, e.code, e.delete, e.delete_code] : e ?? null))
    if (a.body.data?.edit) expect.soft(menus(m.body), `${name}: the codes of the menus`).toEqual(menus(a.body))
    if (a.body.nodes) expect.soft(m.body.nodes.slice(0, 3).map((n) => n.read), `${name}: read`).toEqual(a.body.nodes.map((n) => n.read))
    if (a.body.keeps) expect.soft(m.body.keeps, `${name}: keeps`).toEqual(a.body.keeps)
  }
}
/** Every answer of one side, by its name. */
function asker(page, url) {
  const said = {}
  const ask = async (name, method, path, data) => {
    const r = await page.request.fetch(`${url}/api/v1/clusters/acme-lab/network${path}`, { method, data, headers: { 'x-overvisor-intent': '1', origin: url } })
    const text = await r.text()
    const body = /^[[{]/.test(text) ? JSON.parse(text) : { error: `no JSON: ${text}` }
    const codes = (list) => [...new Set((list ?? []).map((x) => x.code))].sort()
    said[name] = { status: r.status(), error: body.error ?? null, codes: codes(body.refused), warns: codes(body.warnings), body }
    return body
  }
  return { said, ask, digest: async (name = 'the page') => (await ask(name, 'GET', '/sdn')).data.edit.digest }
}
const zero = '0'.repeat(64)
const vnet = (more = {}) => ({ zone: 'office', tag: 70, alias: null, vlanaware: false, isolate_ports: false, ...more })
const subnet = (more = {}) => ({ cidr: '10.20.61.0/24', gateway: '10.20.61.1', snat: false, ...more })

test('the mock answers as the API does: status, fields and error of every route', async ({ page, real }) => {
  // the same story on both: the VNet staff in the VLAN zone office with the guest shop1 on it, and the VNet apps with its subnet in a Simple zone
  const sides = [{ url: real, simple: 'lab', bridge: 'vmbr1' }, { url: MOCK, simple: 'internal', bridge: 'vmbr0' }]
  await page.request.get(`${MOCK}/__mock/session?role=admin`)
  await page.request.get(`${MOCK}/__mock/network02?on=1&time=60000`)
  await page.request.get(`${MOCK}/__mock/sdn02?on=1&clean=1`)
  const story = async (s) => {
    const { said, ask, digest } = asker(page, s.url)
    let d = await digest()
    const check = (name, more) => ask(`check, ${name}`, 'POST', '/sdn/check', { digest: d, op: 'create', ...more })
    const zone = (more = {}) => ({ nodes: null, mtu: null, bridge: s.bridge, ...more })
    const own = `${s.simple}-10.20.50.0-24`
    await ask('watch, nothing', 'GET', '/watch')
    await ask('staged, nothing', 'GET', '/sdn/staged')
    await check('a zone', { kind: 'zone', id: 'more', type: 'vlan', values: zone() })
    await check('a simple zone', { kind: 'zone', id: 'more', type: 'simple', values: { nodes: ['node1'], mtu: null } })
    await check('a QinQ zone', { kind: 'zone', id: 'more', type: 'qinq', values: zone({ tag: 300, vlan_protocol: null }) })
    await check('a VXLAN zone', { kind: 'zone', id: 'more', type: 'vxlan', values: { nodes: null, mtu: null, peers: ['10.20.0.21', '10.20.0.22'] } })
    await check('no such bridge', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ bridge: 'vmbr9' }) })
    await check('a large MTU', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ mtu: 9000 }) })
    await check('a name that is taken', { kind: 'zone', id: 'office', type: 'vlan', values: zone() })
    await check('a VNet that is there', { kind: 'vnet', id: 'staff', values: vnet() })
    await check('a VNet', { kind: 'vnet', id: 'guest', values: vnet() })
    await check('the tag of another VNet', { kind: 'vnet', id: 'guest', values: vnet({ tag: 10 }) })
    await check('a subnet', { kind: 'subnet', vnet: 'apps', values: subnet() })
    await check('a subnet with SNAT', { kind: 'subnet', vnet: 'apps', values: subnet({ snat: true }) })
    await check('a taken gateway', { kind: 'subnet', vnet: 'apps', values: subnet({ cidr: '10.20.0.0/24', gateway: '10.20.0.1' }) })
    await check('a subnet that is there', { kind: 'subnet', vnet: 'apps', values: subnet({ cidr: '10.20.50.0/24', gateway: '10.20.50.1' }) })
    await check('a VNet changes', { op: 'change', kind: 'vnet', id: 'staff', values: vnet({ tag: 11, alias: 'Office' }) })
    await check('a zone changes', { op: 'change', kind: 'zone', id: s.simple, values: { nodes: null, mtu: 1400 } })
    await check('a subnet changes', { op: 'change', kind: 'subnet', vnet: 'apps', id: own, values: subnet({ cidr: '10.20.50.0/24', gateway: null }) })
    await check('a node leaves a zone', { op: 'change', kind: 'zone', id: 'office', values: zone({ nodes: ['node1'] }) })
    await check('VLAN-aware with a subnet', { op: 'change', kind: 'vnet', id: 'apps', values: vnet({ zone: s.simple, tag: null, vlanaware: true }) })
    await check('delete a zone in use', { op: 'delete', kind: 'zone', id: 'office' })
    await check('delete a VNet with a guest', { op: 'delete', kind: 'vnet', id: 'staff' })
    await check('delete a VNet with a subnet', { op: 'delete', kind: 'vnet', id: 'apps' })
    await check('delete a subnet', { op: 'delete', kind: 'subnet', vnet: 'apps', id: own })
    // what is wrong with the request
    await check('wrong: the type', { kind: 'zone', id: 'more', type: 'evpn', values: {} })
    await check('wrong: no type', { kind: 'zone', id: 'more', values: zone() })
    await check('wrong: a type for a VNet', { kind: 'vnet', id: 'guest', type: 'vlan', values: vnet() })
    await check('wrong: the name', { kind: 'zone', id: '9x', type: 'vlan', values: zone() })
    await check('wrong: the name of a VNet', { kind: 'vnet', id: '9x', values: vnet() })
    await check('wrong: no name', { kind: 'vnet', values: vnet() })
    await check('wrong: a name for a subnet', { kind: 'subnet', vnet: 'apps', id: 'x-1', values: subnet() })
    await check('wrong: a subnet without its VNet', { kind: 'subnet', values: subnet() })
    await check('wrong: no node', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ nodes: [] }) })
    await check('wrong: an unknown node', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ nodes: ['nodex'] }) })
    await check('wrong: the MTU', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ mtu: 1 }) })
    await check('wrong: the bridge', { kind: 'zone', id: 'more', type: 'vlan', values: zone({ bridge: 'No bridge' }) })
    await check('wrong: one peer', { kind: 'zone', id: 'more', type: 'vxlan', values: { nodes: null, mtu: null, peers: ['10.20.0.21'] } })
    await check('wrong: a field too many', { kind: 'vnet', id: 'guest', values: { ...vnet(), dhcp: true } })
    await check('wrong: no values', { kind: 'vnet', id: 'guest' })
    await check('wrong: no such zone', { kind: 'vnet', id: 'guest', values: vnet({ zone: 'nozone' }) })
    await check('wrong: no tag', { kind: 'vnet', id: 'guest', values: vnet({ tag: null }) })
    await check('wrong: a large tag', { kind: 'vnet', id: 'guest', values: vnet({ tag: 5000 }) })
    await check('wrong: a tag in a Simple zone', { kind: 'vnet', id: 'guest', values: vnet({ zone: s.simple }) })
    await check('wrong: the alias', { kind: 'vnet', id: 'guest', values: vnet({ alias: 'Büro' }) })
    await check('wrong: the network', { kind: 'subnet', vnet: 'apps', values: subnet({ cidr: '10.20.61.1/24' }) })
    await check('wrong: a small network', { kind: 'subnet', vnet: 'apps', values: subnet({ cidr: '10.20.61.0/31' }) })
    await check('wrong: the gateway', { kind: 'subnet', vnet: 'apps', values: subnet({ gateway: '10.20.62.1' }) })
    await check('wrong: SNAT without a gateway', { kind: 'subnet', vnet: 'apps', values: subnet({ gateway: null, snat: true }) })
    await check('wrong: another zone', { op: 'change', kind: 'vnet', id: 'staff', values: vnet({ zone: s.simple, tag: null }) })
    await check('wrong: another network', { op: 'change', kind: 'subnet', vnet: 'apps', id: own, values: subnet() })
    await check('not there', { op: 'delete', kind: 'zone', id: 'nozone' })
    await check('not there, a VNet', { kind: 'subnet', vnet: 'novnet', values: subnet() })
    await check('not there, a subnet', { op: 'delete', kind: 'subnet', vnet: 'apps', id: 'x-10.20.99.0-24' })
    await check('changed', { digest: zero, kind: 'vnet', id: 'guest', values: vnet() })
    await check('a field that is not one', { kind: 'vnet', id: 'guest', values: vnet(), node: 'x' })
    // writes
    await ask('write, a field that is not one', 'POST', '/sdn/vnets', { digest: d, id: 'guest', values: vnet(), node: 'x' })
    await ask('write, refused', 'POST', '/sdn/vnets', { digest: d, id: 'guest', values: vnet({ tag: 10 }) })
    await ask('write, changed', 'DELETE', '/sdn/vnets/staff', { digest: zero })
    await ask('write, not there', 'DELETE', '/sdn/vnets/novnet', { digest: d })
    await ask('write, no name of a VNet', 'DELETE', '/sdn/vnets/x', { digest: d })
    await ask('throw away, nothing', 'DELETE', '/sdn/staged', { digest: d, confirm: 'acme-lab' })
    await ask('apply, nothing', 'POST', '/sdn/apply', { digest: d, confirm: 'acme-lab' })
    d = (await ask('a new VNet', 'POST', '/sdn/vnets', { digest: d, id: 'guest', values: vnet() })).digest
    await ask('a new subnet', 'POST', '/sdn/vnets/apps/subnets', { digest: d, values: subnet() })
    d = await digest()
    await ask('a new zone', 'POST', '/sdn/zones', { digest: d, id: 'more', type: 'vlan', values: zone() })
    d = await digest()
    await ask('a VNet changes', 'PUT', '/sdn/vnets/guest', { digest: d, values: vnet({ alias: 'Guests' }) })
    d = await digest()
    await ask('a zone goes', 'DELETE', '/sdn/zones/more', { digest: d })
    d = await digest()
    await ask('a subnet goes', 'DELETE', `/sdn/vnets/apps/subnets/${own}`, { digest: d })
    d = await digest()
    await check('waits to be deleted', { op: 'change', kind: 'subnet', vnet: 'apps', id: own, values: subnet({ cidr: '10.20.50.0/24', gateway: null }) })
    await check('there again before it is gone', { kind: 'subnet', vnet: 'apps', values: subnet({ cidr: '10.20.50.0/24', gateway: null }) })
    said['the page, waiting'] = said['the page']
    await ask('staged', 'GET', '/sdn/staged')
    await ask('the name', 'POST', '/sdn/apply', { digest: d, confirm: 'x' })
    await ask('apply, changed', 'POST', '/sdn/apply', { digest: zero, confirm: 'acme-lab' })
    await ask('throw away', 'DELETE', '/sdn/staged', { digest: d, confirm: 'acme-lab' })
    d = await digest()
    await ask('a new VNet again', 'POST', '/sdn/vnets', { digest: d, id: 'guest', values: vnet() })
    d = await digest()
    await ask('stop waiting, for nothing', 'POST', '/watch/end', { confirm: 'acme-lab' })
    await ask('apply', 'POST', '/sdn/apply', { digest: d, confirm: 'acme-lab' })
    await ask('watch, running', 'GET', '/watch')
    await ask('stop waiting, too early', 'POST', '/watch/end', { confirm: 'acme-lab' })
    await ask('busy', 'POST', '/sdn/vnets', { digest: d, id: 'guest2', values: vnet({ tag: 71 }) })
    await ask('staged, busy', 'GET', '/sdn/staged')
    await ask('the page, busy', 'GET', '/sdn')
    await ask('a node, busy', 'GET', '')
    return said
  }
  const [api, mock] = [await story(sides[0]), await story(sides[1])]
  expect(Object.keys(api).length).toBeGreaterThan(80)
  compare(api, mock)
})

test.describe('when something goes wrong', () => {
  test.use({ patience: 3 })
  test('the mock answers as the API does: locks, lost answers, a node that is off, what waits elsewhere, nodes that stay silent', async ({ page, real }) => {
    test.setTimeout(90_000)
    // the same thing on both, in the words of each
    const TOLD = {
      locked: ['lock=1', 'write=locked'], unlocked: ['lock=0', 'write=&lock=0'], 'lock lost': ['fail=POST:/lock:done', 'write=lock-unknown'], 'our lock': ['controllers=0', 'write=lock-own'], 'no role': ['fail=POST:/lock:403', 'write=denied'],
      'no answer': ['fail=POST:/vnets:done', 'write=uncertain'], error: ['fail=POST:/vnets:500', 'write=pve'], other: ['meanwhile=1', 'write=differs'], stays: ['fail=DELETE:/lock:500,500,500', 'write=lock-left'], 'stays, and no answer': ['fail=DELETE:/lock:500,500,500&fail2=POST:/vnets:done', 'write=uncertain-left'], stuck: ['fail=DELETE:/lock:500', 'lock=1'],
      dhcp: ['also=dhcp:none', 'also=dhcp:none'], setting: ['also=bridge-disable-mac-learning:1', 'also=bridge_disable_mac_learning:1'], mute: ['mute=node3', 'warn=way_silent'], loud: ['mute=none', 'warn='],
      off: ['offline=node3', 'offline=node3'], on: ['offline=none', 'offline=none'], controller: ['controllers=1', 'controllers=1'], none: ['controllers=0', 'controllers=0'], evpn: ['evpn=1', 'evpn=1'], unread: ['dry=node2', 'dry=node2'], read: ['dry=none', 'dry=none'],
      cut: ['cuts=node2,node3', 'apply=no_answer'],
    }
    const story = async (k) => {
      const url = [real, MOCK][k]
      const { said, ask, digest } = asker(page, url)
      const tell = async (what) => expect((await page.request.get(k ? `${MOCK}/__mock/sdn02?${TOLD[what][k]}` : `${real}/__real/set?${TOLD[what][k]}`)).ok()).toBe(true)
      const add = (name, d, id = 'guest', tag = 70) => ask(name, 'POST', '/sdn/vnets', { digest: d, id, values: vnet({ tag }) })
      const both = { digest: '', confirm: 'acme-lab' }
      const clean = async () => { const d = await digest(); await ask('put back', 'DELETE', '/sdn/staged', { ...both, digest: d }) }
      let d = await digest()
      await tell('locked')
      await add('somebody else has the lock', d)
      await tell('unlocked')
      await tell('no role')
      await add('the role is missing', d)
      await tell('lock lost')
      await add('the lock\'s answer is lost', d)
      await digest('the page, the lock is not known')
      await tell('our lock')
      await add('it may be our own lock', d)
      await tell('unlocked')
      await tell('error')
      await add('Proxmox answers with an error', d)
      await tell('no answer')
      await add('the answer of a change is lost', d)
      await clean()
      await tell('other')
      await add('something else is staged', await digest())
      await clean()
      await tell('stays')
      await add('the lock stays', await digest())
      d = await digest('the page, the lock stays')
      await tell('stuck')
      await add('the lock still stays', d, 'other', 71)
      await tell('unlocked')
      await clean()
      await tell('stays, and no answer')
      await add('the lock stays, and no answer', await digest())
      await digest('the page, the lock stays after no answer')
      await clean()
      await tell('dhcp')
      d = await digest()
      await ask('staged, DHCP waits', 'GET', '/sdn/staged')
      await ask('apply, DHCP waits', 'POST', '/sdn/apply', { ...both, digest: d })
      await clean()
      await tell('setting')
      await ask('staged, another setting waits', 'GET', '/sdn/staged')
      await clean()
      await add('put there again', await digest())
      await tell('mute')
      await ask('staged, a way is silent', 'GET', '/sdn/staged')
      await tell('loud')
      await tell('unread')
      await ask('staged, a dry run cannot be read', 'GET', '/sdn/staged')
      await tell('read')
      await tell('off')
      // the API keeps the state of the nodes for 5 s
      await expect.poll(async () => { d = await digest('the page, a node is off'); return said['the page, a node is off'].body.data.edit.code }, { timeout: 10_000 }).toBe('node_offline')
      await ask('check, a node is off', 'POST', '/sdn/check', { digest: d, op: 'create', kind: 'vnet', id: 'other', values: vnet({ tag: 71 }) })
      await ask('staged, a node is off', 'GET', '/sdn/staged')
      await ask('apply, a node is off', 'POST', '/sdn/apply', { ...both, digest: d })
      await tell('on')
      await expect.poll(async () => { await digest(); return said['the page'].body.data.edit.can }, { timeout: 10_000 }).toBe(true)
      await tell('controller')
      // changed in Proxmox, not here: a refused write makes the API forget its copy of the page
      await page.request.post(`${url}/api/v1/clusters/acme-lab/network/sdn/apply`, { data: { ...both, digest: zero }, headers: { 'x-overvisor-intent': '1', origin: url } })
      d = await digest('the page, a controller waits')
      expect(said['the page, a controller waits'].body.data.other_pending.some((o) => o.count)).toBe(true)
      await ask('staged, a controller waits', 'GET', '/sdn/staged')
      await ask('throw away, a controller waits', 'DELETE', '/sdn/staged', { ...both, digest: d })
      await tell('none')
      await tell('cut')
      d = await digest()
      await ask('apply', 'POST', '/sdn/apply', { ...both, digest: d })
      expect(said.apply.body, JSON.stringify(said.apply.body)).toHaveProperty('watch')
      await expect.poll(async () => (await ask('watch, no answer', 'GET', '/watch')).watch?.state, { timeout: 25_000 }).toBe('no_answer')
      await ask('busy, no answer', 'POST', '/sdn/zones', { digest: d, id: 'more', type: 'simple', values: { nodes: null, mtu: null } })
      await ask('stop waiting, the name', 'POST', '/watch/end', { confirm: 'node2' })
      await ask('stop waiting', 'POST', '/watch/end', { confirm: 'acme-lab' })
      await ask('watch, ended', 'GET', '/watch')
      if (!k) await page.request.get(`${real}/__real/set?back=1&cuts=`)
      await tell('evpn')
      d = await digest('the page, with EVPN')
      await ask('check, an EVPN zone', 'POST', '/sdn/check', { digest: d, op: 'delete', kind: 'zone', id: 'fabric' })
      await add('beside EVPN', d, 'other', 71)
      await ask('staged, with EVPN', 'GET', '/sdn/staged')
      return said
    }
    await page.request.get(`${MOCK}/__mock/session?role=admin`)
    await page.request.get(`${MOCK}/__mock/network02?on=1&time=300`)
    await page.request.get(`${MOCK}/__mock/sdn02?on=1&clean=1`)
    const [api, mock] = await Promise.all([story(0), story(1)])
    expect(Object.keys(api).length).toBe(38)
    compare(api, mock)
  })
})
