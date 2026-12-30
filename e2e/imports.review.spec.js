// SPDX-License-Identifier: AGPL-3.0-or-later
// The page and the API say the same words: real answers of overvisor-api (e2e/imports_real.py) go through src/lib/imports.js and the dialog, and what these make goes back to
// the API. It needs a Python with the API's test packages: PW_PYTHON, or api/.venv.
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { expect, test } from './helpers'
import { batchForm, batchOf, canImport, effective, importBody, importForm, kindOf, readDescription, rowName, stopOf } from '../src/lib/imports'

const PYTHON = process.env.PW_PYTHON || (existsSync('api/.venv/bin/python') ? 'api/.venv/bin/python' : null)
test.skip(!PYTHON, 'no Python with the API\'s packages: set PW_PYTHON or make api/.venv')
test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

function ask(...input) {
  const p = spawnSync(PYTHON, ['e2e/imports_real.py'], { input: JSON.stringify(input), encoding: 'utf8' })
  if (p.status !== 0) throw new Error(p.stderr)
  return JSON.parse(p.stdout.trim().split('\n').pop())
}
const LIST = (storage) => ({ method: 'GET', path: `/api/v1/nodes/node2/storage/${storage}/content?content=import` })
const LOOK = (volid) => ({ method: 'GET', path: `/api/v1/nodes/node2/storage/${volid.split(':')[0]}/import?volume=${encodeURIComponent(volid)}` })
const CTX = { node: 'node2', targets: ['san-vm', 'files-smb'], bridges: ['vmbr0'], names: new Set(), usedIds: new Set() }

test('every description of the API is read whole, and the body of the form is one that the API takes', () => {
  const lists = ask(LIST('local'), LIST('esx-lab')).answers.map((a) => a.body.data)
  const rows = lists.flat()
  expect(rows.length).toBeGreaterThan(10)
  for (const r of rows) {
    expect(kindOf(r), r.volid).not.toBeNull()
    expect(rowName(r)).toBe(r.name)
  }
  const answers = ask(...rows.map((r) => LOOK(r.volid))).answers
  const bodies = []
  rows.forEach((r, i) => {
    expect(answers[i].status, r.volid).toBe(200)
    const raw = answers[i].body.data
    const d = readDescription(raw)
    // nothing is lost or renamed on the way, but for `scsihw`, which the page does not use, and a model that is not known
    expect({ ...d, vm: d.vm && { ...d.vm, scsihw: raw.vm.scsihw } }).toEqual({ ...raw, nets: raw.nets.map((n) => ({ ...n, model: n.model === 'unknown' ? null : n.model })) })
    if (!canImport(r) || stopOf(d)) return
    const form = importForm(d)
    if (!d.vm) Object.assign(form, { name: `disk-${i}`, ostype: 'l26', cores: '2', memory: '1024' })
    form.nets = form.nets.map((n) => ({ ...n, vlan: '20', keep_mac: true }))
    const { body, errors } = importBody(form, d, r.volid.split(':')[0], CTX)
    expect(errors, r.volid).toEqual([])
    expect(effective(form, d, CTX).target).toBe('san-vm')
    bodies.push(body)
  })
  expect(bodies.length).toBeGreaterThan(4)
  const plans = ask(...bodies.map((body) => ({ method: 'POST', path: '/api/v1/imports/plan', body })))
  plans.answers.forEach((a, i) => {
    expect(a.status, `${bodies[i].volume}: ${JSON.stringify(a.body)}`).toBe(200)
    expect(Object.keys(a.body.data).sort()).toEqual(['bytes', 'call', 'node', 'params', 'vmid', 'warnings', 'working_bytes'])
  })
  expect(plans.sent).toEqual([])
  const made = ask({ method: 'POST', path: '/api/v1/imports', body: bodies[0] })
  expect(made.answers[0].status).toBe(202)
  expect(Object.keys(made.answers[0].body)).toEqual(expect.arrayContaining(['upid', 'node', 'vmid', 'job']))
  expect(made.sent).toHaveLength(1)
})

test('several VMs of an ESXi host: the API takes what the page makes of its own descriptions, and names the VM that it refuses', () => {
  const rows = ask(LIST('esx-lab')).answers[0].body.data
  const vms = ask(...rows.map((r) => LOOK(r.volid))).answers.map((a, i) => ({ volid: rows[i].volid, name: rowName(rows[i]), d: readDescription(a.body.data) }))
  expect(vms.every((v) => v.d.host?.server === '10.20.0.90')).toBe(true)
  const b = batchOf(vms, { ...batchForm(), vlan: '20' }, 'esx-lab', { ...CTX, avail: {} })
  expect(b.errors).toEqual([])
  expect(b.items).toHaveLength(1)
  const busy = vms.find((v) => v.volid.includes('/busy/'))
  expect(b.rows.find((r) => r.volid === busy.volid).out.fix).toContain('Shut it down')
  const post = (items) => ({ method: 'POST', path: '/api/v1/imports/batch', body: { items } })
  const good = ask(post(b.items)).answers[0]
  expect(good.status, JSON.stringify(good.body)).toBe(202)
  expect(good.body.job).toMatch(/^[0-9a-f]{16}$/)
  expect(good.body.vms.map((v) => v.name)).toEqual(b.items.map((x) => x.name))
  // the page never sends a VM that runs; one that was started since comes back with its place in the request
  const bad = ask(post([b.items[0], { ...b.items[0], volume: busy.volid, seen: busy.d.seen, name: 'busy' }]))
  expect(bad.answers[0]).toMatchObject({ status: 409, body: { error: 'not_importable', code: 'guest_running', index: 1 } })
  expect(bad.sent).toEqual([])
})

/** The Import tab on the mock, with the real API's list and descriptions of the storage `local`. */
async function realTab(page, change = (answer) => answer) {
  await page.request.get('/__mock/session?role=admin&task_ms=600')
  await page.route(/\/storage\/local\/(content\?.*content=import|import\?)/, (r) => {
    const u = new URL(r.request().url())
    const a = change(ask({ method: 'GET', path: `/api/v1/nodes/node2/storage/local/${u.pathname.split('/').pop()}${u.search}` }).answers[0], u)
    return r.fulfill({ status: a.status, json: a.body })
  })
  await page.goto('/storage')
  await page.getByTestId('content-kind-import').click()
}
const row = (page, name) => page.getByTestId('content-row').filter({ hasText: name })

test('the texts of a hostile OVA, as the real API passes them on, are only text in the page', async ({ page }) => {
  await realTab(page)
  await row(page, 'hostile.ova').getByTestId('import-open').click()
  const d = page.getByTestId('import-details')
  await expect(d.locator('[data-code=unknown_value]').first()).toBeVisible()
  await expect(d.locator('img, script, a')).toHaveCount(0)
  const text = await d.innerText()
  expect(text).not.toMatch(/[\u001b\u202e]/)
  expect(text).not.toMatch(/hookscript|snippets|monitor stdio/)
  expect(Math.max(...text.split(/\s+/).map((x) => x.length))).toBeLessThanOrEqual(200)
})

test('a proxy that lost the node: the person is told that the import may have started, and it is not sent again', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=600')
  let n = 0
  await page.route('**/imports', (r) => { n += 1; return r.fulfill({ status: 502, json: { error: 'pve_refused', upstream_status: 596, detail: 'Proxmox answered 596' } }) })
  await page.goto('/storage')
  await page.getByTestId('content-kind-import').click()
  await row(page, 'app-web1.ova').getByTestId('import-start').click()
  const submit = page.getByTestId('import-submit')
  await expect(submit).not.toHaveAttribute('aria-disabled', 'true')
  await submit.click()
  await expect(page.getByTestId('import-unsure')).toContainText('It is not known whether the import started')
  await submit.click({ force: true })
  expect(n).toBe(1)
})
