// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: a container's settings, edited with the VM page's menus, side panel and pending review: what each editor sends, what is
// refused and how it is said, what waits for a restart, and where no editor is offered. Against the mock's answers by the contract
// (e2e/mock-lxc03.mjs).
import AxeBuilder from '@axe-core/playwright'
import { expect, expectReason, menuItem, panel, rowMenuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })
test.beforeEach(({ page }) => page.request.get('/__mock/session?role=admin&task_ms=300'))

const NODE = { 311: 'node4', 312: 'node1', 313: 'node1', 314: 'node1', 315: 'node1' }
const mock = (page, q) => page.request.get(`/__mock/ct?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const row = (page, id) => page.getByTestId('ct-table').getByTestId(`hw-row-${id}`)
const inPanel = (page, id) => panel(page).getByTestId(`hw-row-${id}`)
const config = async (page, id) => (await (await page.request.get(`/api/v1/clusters/acme-lab/vms/${NODE[id]}/${id}`)).json()).data.config
const DIGEST = expect.stringMatching(/^[0-9a-f]{40}$/)
/** The change that the page sends when `click` is done. */
async function sends(page, click, id, call, body, status = 200) {
  const c = page.waitForRequest((r) => r.method() !== 'GET' && /\/cts\//.test(r.url()))
  await click()
  const r = await c
  expect({ call: `${r.method()} ${new URL(r.url()).pathname.replace(/^.*(?=\/cts\/)/, '')}`, body: r.postDataJSON(), status: (await r.response()).status() })
    .toEqual({ call: call.replace(' ', ` /cts/${NODE[id]}/${id}`), body, status })
}
/** The change that is sent when `click` is done: its body, and the status of the answer. */
async function sent(page, click) {
  const c = page.waitForRequest((r) => r.method() !== 'GET' && /\/cts\//.test(r.url()))
  await click()
  const r = await c
  return { body: r.postDataJSON(), status: (await r.response()).status() }
}
const confirm = (page) => () => panel(page).getByTestId('confirm-submit').click()
const save = (page) => () => panel(page).getByTestId('hw-save').click()
const submit = (page) => () => panel(page).getByTestId('inline-confirm-submit').click()
/** Nothing is sent without the whole name; then it is. */
async function typed(page, name) {
  const n = (await writes(page)).length
  const send = panel(page).getByTestId('confirm-submit')
  for (const t of ['', name.slice(0, -1), name.toUpperCase()]) { await panel(page).getByTestId('confirm-input').fill(t); await send.click({ force: true }) }
  expect((await writes(page)).length).toBe(n)
  await panel(page).getByTestId('confirm-input').fill(name)
  return () => send.click()
}
const fill = async (page, fields) => {
  for (const [id, v] of Object.entries(fields)) {
    const f = panel(page).getByTestId(id)
    if (typeof v === 'boolean') await f.setChecked(v)
    else if (await f.evaluate((e) => e.tagName) === 'SELECT') await f.selectOption(v)
    else await f.fill(v)
  }
}

const NO_ANSWER = { status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"Proxmox did not answer"}' }
/** A change sent to the mock as the page would send it, without the page: { status, body } of the answer. */
const raw = async (page, id, method, path, data) => {
  const r = await page.request.fetch(`/api/v1/clusters/acme-lab/cts/${NODE[id]}/${id}${path}`, { method, data, headers: { 'X-Overvisor-Intent': '1' } })
  return { status: r.status(), body: await r.json() }
}
const pendingOfCt = async (page, id) => (await (await page.request.get(`/api/v1/clusters/acme-lab/vms/${NODE[id]}/${id}/pending`)).json()).data.filter((x) => 'pending' in x || x.delete)

// ---- what is offered ----
test('the menus: what a container has, and no field for what Overvisor never sets', async ({ page }) => {
  await page.goto('/guests/312')
  await menuItem(page, 'edit', 'edit-cpu')
  await expect(page.getByTestId('menu-edit-menu').getByRole('menuitem')).toHaveText([/^Processor \(CPU\)…/, /^Memory and swap…/, 'Storage…', 'Network…', 'DNS…', 'Time zone…', 'Console settings…', 'Nesting…', 'Options…'])
  await page.keyboard.press('Escape')
  await menuItem(page, 'add', 'add-disk')
  await expect(page.getByTestId('menu-add-menu').getByRole('menuitem')).toHaveText(['Mount point…', 'Network card…'])
  const labels = []
  for (const p of ['cpu', 'memory', 'dns', 'timezone', 'console-settings', 'nesting', 'add-disk', 'add-net', 'options', 'hw-edit&row=rootfs', 'hw-edit&row=mp0', 'hw-edit&row=net0']) {
    await page.goto(`/guests/312?panel=${p}`)
    await expect(panel(page).locator('form'), p).toBeVisible()
    const text = await panel(page).innerText()
    expect(text, p).not.toMatch(/\bVMs?\b|vCPU|QEMU|guest agent/)
    labels.push(...await panel(page).locator('form label, form [aria-label]').evaluateAll((l) => l.map((e) => `${e.textContent} ${e.getAttribute('aria-label') ?? ''}`)))
  }
  expect(labels.length).toBeGreaterThan(40)
  expect(labels.filter((t) => /cmode|console mode|unprivileged|hook|device pass|lxc\.|\benv|entrypoint|id ?map|architecture|os type|lock|debug|fuse|keyctl/i.test(t))).toEqual([])
  // the console mode is shown
  await page.goto('/guests/312?panel=console-settings')
  await expect(inPanel(page, 'console').getByTestId('hw-summary')).toHaveText('tty (default) · 2 ttys')
})

const EDITS = {
  cpu: ['cores, limit and weight', { 'hw-cores': '2', 'hw-cpulimit': '1.5', 'hw-cpuunits': '200' }, { cores: 2, cpulimit: 1.5, cpuunits: 200 }, ['cores', '2 cores · limit 1.5 CPUs · weight 200']],
  memory: ['memory and swap', { 'hw-memory': '4096', 'hw-swap': '0' }, { memory: 4096, swap: 0 }, ['swap', 'None']],
  dns: ['servers and search domains', { 'hw-nameserver': '10.20.0.61', 'hw-searchdomain': 'acme.example, lab.acme.example' }, { nameserver: ['10.20.0.61'], searchdomain: ['acme.example', 'lab.acme.example'] }, ['dns', 'servers 10.20.0.61 · search acme.example lab.acme.example']],
  timezone: ['the time zone', { 'hw-timezone': 'Europe/Zurich' }, { timezone: 'Europe/Zurich' }, ['timezone', 'Europe/Zurich']],
  'console-settings': ['the ttys and the console device', { 'hw-tty': '4', 'hw-console': false }, { tty: 4, console: false }, ['console', 'tty (default) · 4 ttys · /dev/console off']],
  nesting: ['nesting', { 'hw-nesting': true }, { nesting: true }, ['features', 'nesting']],
}
for (const [id, [what, fields, changes, [at, text]]] of Object.entries(EDITS)) {
  test(`edit ${what}: only what changed is sent; a stopped container has it at once`, async ({ page }) => {
    await page.goto('/guests/313/resources')
    await expect(row(page, 'memory')).toBeVisible()
    await (await menuItem(page, 'edit', `edit-${id}`)).click()
    await expect(panel(page).getByTestId('hw-save')).toHaveAttribute('aria-disabled', 'true')
    await fill(page, fields)
    await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes })
    await expect(panel(page).getByTestId('hw-saved')).toBeVisible()
    await panel(page).getByTestId('panel-close').click()
    await expect(row(page, at).getByTestId('hw-summary')).toHaveText(text)
    await expect(page.getByTestId('header-pending')).toHaveCount(0)
  })
}

test('nesting says what it does; emptied fields are deleted; a wrong value is said and not sent', async ({ page }) => {
  await page.goto('/guests/313?panel=nesting')
  await expect(panel(page).getByTestId('hw-form-features')).toContainText("The container sees the host's /proc and /sys. Needed by systemd services that isolate themselves, and by containers inside the container.")
  await page.goto('/guests/313?panel=dns')
  await fill(page, { 'hw-nameserver': '', 'hw-searchdomain': '' })
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, delete: ['nameserver', 'searchdomain'] })
  await page.goto('/guests/313?panel=cpu')
  const n = (await writes(page)).length
  for (const [k, v, says] of [['hw-cores', '0', 'Cores: 1 to 8192'], ['hw-cpulimit', '1.2345', 'CPU limit: 0 to 8192, at most 3 decimals (0 is no limit)']]) {
    await fill(page, { [k]: v })
    await expect(panel(page).getByTestId('hw-notes')).toContainText(says)
  }
  await panel(page).getByTestId('hw-save').click({ force: true })
  expect((await writes(page)).length).toBe(n)
})

// ---- volumes ----
test('volumes: add, grow, options, detach with the name, attach again, delete with the name', async ({ page }) => {
  await page.goto('/guests/313/resources')
  await (await menuItem(page, 'add', 'add-disk')).click()
  await expect(panel(page).getByRole('heading').first()).toHaveText('Add mount point · wiki1')
  await expect(panel(page).getByTestId('hw-new-storage').locator('option')).toHaveText(['Choose…', /^san-vm \(/, /^scratch \(/, /^local-lvm \(/])
  await expect(panel(page).getByTestId('hw-notes')).toContainText('Path: an absolute path')
  await fill(page, { 'hw-new-storage': 'scratch', 'hw-new-size': '4', 'hw-mp': '/data', 'hw-mo-noatime': true })
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, add_volumes: [{ key: 'mp0', storage: 'scratch', size_gb: 4, mp: '/data', backup: true, mountoptions: ['noatime'] }] })
  await panel(page).getByTestId('panel-close').click()
  await expect(row(page, 'mp0').getByTestId('hw-summary')).toHaveText(/^\/data · scratch:\S+ · 4\.0 GiB · noatime$/)

  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-resize')).click()
  await expect(panel(page).getByTestId('resize-form')).toContainText('Proxmox cannot shrink a volume.')
  await fill(page, { 'resize-gb': '0' })
  await expect(panel(page).getByTestId('inline-confirm-submit')).toHaveAttribute('aria-disabled', 'true')
  await fill(page, { 'resize-gb': '2' })
  await sends(page, submit(page), 313, 'PUT /volumes/mp0/resize', { grow_gb: 2, digest: DIGEST }, 202)
  await expect(row(page, 'mp0').getByTestId('hw-summary')).toContainText('6.0 GiB', { timeout: 10_000 })
  await panel(page).getByTestId('panel-close').click()

  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'row-edit')).click()
  await fill(page, { 'hw-mp': '/srv/data', 'hw-vol-backup': false, 'hw-vol-ro': true, 'hw-vol-acl': 'on', 'hw-mo-noatime': false })
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes: { mp0: { mp: '/srv/data', backup: null, ro: true, acl: true, mountoptions: null } } })
  await panel(page).getByTestId('panel-close').click()
  await expect(row(page, 'mp0').getByTestId('hw-summary')).toHaveText(/^\/srv\/data · .* · read-only · not backed up · acl=1$/)

  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-detach')).click()
  await expect(panel(page)).toContainText('mp0 (/srv/data) is taken out of the container.')
  await sends(page, await typed(page, 'wiki1'), 313, 'POST /volumes/mp0/detach', { confirm: 'wiki1', digest: DIGEST })
  await expect(row(page, 'unused0')).toBeVisible()
  await expect(row(page, 'mp0')).toHaveCount(0)

  await page.goto('/guests/313/resources')
  await (await rowMenuItem(page, row(page, 'unused0'), 'row-menu', 'disk-attach')).click()
  await expect(panel(page).getByTestId('attach-form')).toContainText('Attach unused0 as mp0?')
  await fill(page, { 'hw-mp': '/data' })
  // changed meanwhile: it closes, because unused0 may be another volume now; one line says so, and the person chooses again
  await mock(page, 'vmid=313&set=cpuunits:150')
  await sends(page, submit(page), 313, 'POST /volumes/unused0/attach', { key: 'mp0', mp: '/data', backup: true, digest: DIGEST }, 409)
  await expect(panel(page).getByTestId('ct-changed')).toHaveText('The configuration changed meanwhile: cpuunits. Nothing was done: choose again.')
  await expect(panel(page).locator('[data-testid=attach-form], [data-testid=inline-error], [data-testid=hw-conflict]')).toHaveCount(0)
  await expect(row(page, 'cores').getByTestId('hw-summary')).toContainText('weight 150')
  await (await rowMenuItem(page, inPanel(page, 'unused0'), 'row-menu', 'disk-attach')).click()
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
  await expect(panel(page).getByTestId('hw-mp')).toHaveValue('')
  await fill(page, { 'hw-mp': '/data' })
  await sends(page, submit(page), 313, 'POST /volumes/unused0/attach', { key: 'mp0', mp: '/data', backup: true, digest: DIGEST })
  await expect(row(page, 'mp0')).toBeVisible()
  await expect(row(page, 'unused0')).toHaveCount(0)

  await page.goto('/guests/313?panel=hw-detach&row=mp0')
  await (await typed(page, 'wiki1'))()
  await expect(panel(page)).toContainText('No device mp0 on wiki1.') // as after a VM's disk
  await page.goto('/guests/313/resources')
  await (await rowMenuItem(page, row(page, 'unused0'), 'row-menu', 'disk-destroy')).click()
  await expect(panel(page)).toContainText('Its data is gone; this cannot be undone.')
  await sends(page, await typed(page, 'wiki1'), 313, 'DELETE /volumes/unused0', { confirm: 'wiki1', digest: DIGEST })
  await expect(row(page, 'unused0')).toHaveCount(0)
})

test('the root disk: grow and options, no detach, no path, no backup option', async ({ page }) => {
  await page.goto('/guests/312/resources')
  await rowMenuItem(page, row(page, 'rootfs'), 'row-menu', 'row-edit')
  await expect(page.getByTestId('row-menu-menu').getByRole('menuitem')).toHaveText(['Edit…', 'Grow…', /^Move…/])
  await page.getByTestId('row-edit').click()
  await expect(panel(page).locator('[data-testid=hw-mp], [data-testid=hw-vol-backup]')).toHaveCount(0)
  await fill(page, { 'hw-mo-discard': true })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { rootfs: { mountoptions: ['discard'] } } })
  await page.goto('/guests/312?panel=hw-detach&row=rootfs')
  await expect(panel(page).getByTestId('panel-unavailable')).toHaveText('Unavailable: Root disk (rootfs) has no detach action.')
})

test('replication switched off is sent; a new volume: the storages and their state, the free space, a path in use until the restart', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-edit&row=mp0')
  await fill(page, { 'hw-vol-replicate': false })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { mp0: { replicate: false } } })
  await mock(page, 'vmid=312&wait=mp0:scratch:vm-312-disk-1,mp=/srv/ci,backup=1,size=40G')
  await page.route(/\/nodes\/node1\/storage\?content=rootdir/, async (r) => {
    const body = await (await r.fetch()).json()
    for (const s of body.data) { if (s.storage === 'san-vm') s.enabled = 0; if (s.storage === 'local-lvm') s.active = 0 }
    await r.fulfill({ json: body })
  })
  await page.goto('/guests/312?panel=add-disk')
  await expect(panel(page).getByTestId('hw-new-storage').locator('option')).toHaveText(['Choose…', /^scratch \((?!.*inactive)/, /^local-lvm \(.*, inactive\)$/])
  await fill(page, { 'hw-new-storage': 'scratch', 'hw-new-size': '4000', 'hw-mp': '/data' })
  await expect(panel(page).getByTestId('hw-warning')).toHaveText(/^4000 GiB is more than the .* free on scratch$/)
  await fill(page, { 'hw-new-size': '4' })
  await expect(panel(page).getByTestId('hw-warning')).toHaveCount(0)
  for (const [mp, says] of [['/var/lib/ci', 'Path: mp0 is mounted at /var/lib/ci until the next start'], ['/srv/ci', 'Path: another volume is mounted at /srv/ci']]) {
    await fill(page, { 'hw-mp': mp })
    await expect(panel(page).getByTestId('hw-notes')).toHaveText(says)
  }
  // what the page cannot know is said by the API
  await fill(page, { 'hw-mp': '/data' })
  for (const detail of ['Two volumes are mounted at /data', 'mp: U+00A0 (NO-BREAK SPACE) is not allowed: use a plain space']) {
    await page.route(/\/312\/resources$/, (r) => r.fulfill({ status: 400, json: { error: 'bad_request', detail } }))
    await save(page)()
    await expect(panel(page).getByTestId('hw-error')).toHaveText(detail)
    await page.unroute(/\/312\/resources$/)
  }
})

test("memory near the node's total is said", async ({ page }) => {
  await page.goto('/guests/313?panel=memory')
  await fill(page, { 'hw-memory': '16000000' })
  await expect(panel(page).getByTestId('hw-warning')).toHaveText(/^\d+ % of node1's memory \(.*\)$/)
  await fill(page, { 'hw-memory': '2048' })
  await expect(panel(page).getByTestId('hw-warning')).toHaveCount(0)
})

test('move: only while it is stopped; with snapshots the source stays', async ({ page }) => {
  await page.goto('/guests/312/resources')
  await expectReason(page, await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-move'), 'Stop the container to move a volume.')
  await page.goto('/guests/312?panel=hw-move&row=mp0')
  await expect(panel(page).getByTestId('panel-unavailable')).toHaveText('Unavailable: Stop the container to move a volume.')
  await page.goto('/guests/313/resources')
  await (await rowMenuItem(page, row(page, 'rootfs'), 'row-menu', 'disk-move')).click()
  await expect(panel(page).getByTestId('move-storage').locator('option')).toHaveText([/^scratch/, /^local-lvm/])
  await fill(page, { 'move-storage': 'local-lvm' })
  await panel(page).getByLabel('Delete the source after the copy').check()
  await sends(page, submit(page), 313, 'POST /volumes/rootfs/move', { storage: 'local-lvm', delete_source: true, digest: DIGEST }, 202)
  await expect(row(page, 'rootfs').getByTestId('hw-summary')).toContainText('local-lvm:', { timeout: 10_000 })
  await mock(page, 'vmid=313&stuck=1')
  await page.goto('/guests/313?panel=hw-move&row=rootfs')
  await panel(page).getByLabel('Delete the source after the copy').check()
  await expect(panel(page)).toContainText('Delete the snapshots, or keep the source volume: Proxmox does not move a volume with snapshots and delete the source.')
  await expect(panel(page).getByTestId('inline-confirm-submit')).toHaveAttribute('aria-disabled', 'true')
  await panel(page).getByLabel('Delete the source after the copy').uncheck()
  await fill(page, { 'move-storage': 'scratch' })
  await sends(page, submit(page), 313, 'POST /volumes/rootfs/move', { storage: 'scratch', delete_source: false, digest: DIGEST }, 202)
  await expect.poll(async () => (await config(page, 313)).unused0).toMatch(/^local-lvm:/)
})

test('S1: the move form sends the storage it shows, also when the volume was moved meanwhile', async ({ page }) => {
  await page.goto('/guests/313?panel=hw-move&row=rootfs')
  const to = panel(page).getByTestId('move-storage')
  await to.selectOption('local-lvm')
  await mock(page, 'vmid=313&set=rootfs:local-lvm:vm-313-disk-0,size=10G') // somebody else moved it there
  const sent = []
  page.on('request', (r) => { if (/\/rootfs\/move$/.test(r.url())) sent.push(r.postDataJSON()) })
  await panel(page).getByTestId('inline-confirm-submit').click()
  await expect(panel(page)).toContainText('Move rootfs off local-lvm?')
  const shown = await to.locator('option:checked').getAttribute('value')
  await panel(page).getByTestId('inline-confirm-submit').click()
  await expect.poll(() => sent.length).toBe(2)
  expect(sent[1].storage).toBe(shown)
})

test('S1, the VM page: a disk that was moved meanwhile, and the storage that is shown is the one that is sent', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=3000')
  await page.goto('/guests/214?panel=hw-resize&row=disk:scsi0')
  await submit(page)() // its task ends while the move form is open: the page reads the VM again
  await panel(page).getByTestId('panel-close').click()
  await page.goto('/guests/214/hardware')
  await (await rowMenuItem(page, page.getByTestId('hw-table').getByTestId('hw-row-disk:scsi0'), 'row-menu', 'disk-move')).click()
  const to = panel(page).getByTestId('move-storage')
  await expect(to).toHaveValue(/./)
  const other = await to.locator('option').last().getAttribute('value')
  await to.selectOption(other)
  await expect(to).toHaveValue(other) // what was picked stays picked
  await page.route(/\/vms\/node4\/214$/, async (r) => { // somebody else moved it there
    const answer = await r.fetch()
    const body = await answer.json()
    body.data.config.scsi0 = body.data.config.scsi0.replace(/^[^:]+/, other)
    await r.fulfill({ response: answer, json: body })
  })
  await expect(panel(page)).toContainText(`Move scsi0 off ${other}?`, { timeout: 20_000 }) // the page reads it again after about 10 seconds
  const shown = await to.locator('option:checked').getAttribute('value')
  expect(shown).not.toBe(other)
  const sending = page.waitForRequest((r) => /\/disks\/scsi0\/move$/.test(r.url()))
  await submit(page)()
  expect((await sending).postDataJSON().storage).toBe(shown)
})

// ---- networks ----
test('networks: change (sent whole, the MAC kept), add, remove; the last one with the name', async ({ page }) => {
  await page.goto('/guests/312/resources')
  const mac = /hwaddr=([^,]+)/.exec((await config(page, 312)).net0)[1]
  await (await rowMenuItem(page, row(page, 'net0'), 'row-menu', 'row-edit')).click()
  await fill(page, { 'hw-net-tag': '20', 'hw-net-firewall': true, 'hw-ip6-mode': 'auto' })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { net0: { name: 'eth0', bridge: 'vmbr0', ip: '10.20.0.82/24', gw: '10.20.0.1', ip6: 'auto', tag: 20, firewall: true } } })
  await panel(page).getByTestId('panel-close').click()
  await expect(row(page, 'net0')).toContainText(`IPv6 by SLAAC · ${mac} · VLAN 20 · firewall on`)

  await (await menuItem(page, 'add', 'add-net')).click()
  await fill(page, { 'hw-net-name': 'eth0' })
  await expect(panel(page).getByTestId('hw-notes')).toContainText('Name: another network is called eth0')
  await fill(page, { 'hw-net-name': 'eth1', 'hw-ip4-mode': 'static' })
  await expect(panel(page).getByTestId('hw-notes')).toContainText('IPv4: an address with /prefix, e.g. 10.20.0.80/24')
  await fill(page, { 'hw-ip4': '10.20.0.182/24' })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { net1: { name: 'eth1', bridge: 'vmbr0', ip: '10.20.0.182/24', firewall: true } } })
  await panel(page).getByTestId('panel-close').click()

  await (await rowMenuItem(page, row(page, 'net1'), 'row-menu', 'row-remove')).click()
  await expect(panel(page).getByTestId('confirm-input')).toHaveCount(0)
  await sends(page, () => panel(page).getByTestId('confirm-submit').click(), 312, 'PUT /resources', { digest: DIGEST, delete: ['net1'] })
  await expect(row(page, 'net1')).toHaveCount(0)
  await page.goto('/guests/312?panel=hw-remove&row=net0')
  await expect(panel(page)).toContainText("This removes the container's last network.")
  await sends(page, await typed(page, 'ci1'), 312, 'PUT /resources', { digest: DIGEST, delete: ['net0'], confirm: 'ci1' })
})

test('F8: an emptied MAC address is not called "generated" when the address stays', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-edit&row=net0')
  await panel(page).getByTestId('hw-net-mac').fill('')
  await expect(panel(page).getByTestId('hw-net-mac')).not.toHaveAttribute('placeholder', 'generated')
})

test('the MAC address: "kept" where the network has one, "generated" for a new one', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-edit&row=net0')
  await fill(page, { 'hw-net-mac': '', 'hw-net-tag': '20' })
  await expect(panel(page).getByTestId('hw-net-mac')).toHaveAttribute('placeholder', 'kept')
  const mac = /hwaddr=([^,]+)/.exec((await config(page, 312)).net0)[1]
  expect((await sent(page, save(page))).body.changes.net0).not.toHaveProperty('hwaddr')
  expect((await config(page, 312)).net0).toContain(`hwaddr=${mac}`)
  await page.goto('/guests/312?panel=add-net')
  await expect(panel(page).getByTestId('hw-net-mac')).toHaveAttribute('placeholder', 'generated')
})

test('F5: a list of bridges that could not be read is not "there is no bridge"', async ({ page }) => {
  await page.route(/\/nodes\/node1\/bridges/, (r) => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"Proxmox did not answer"}' }))
  const read = page.waitForResponse((r) => /\/nodes\/node1\/bridges/.test(r.url()))
  await page.goto('/guests/312?panel=hw-edit&row=net0')
  await panel(page).getByTestId('hw-net-tag').fill('20')
  await read
  await page.waitForLoadState('networkidle')
  await expect(panel(page).getByTestId('hw-net-tag')).toHaveValue('20')
  await expect(panel(page)).not.toContainText('There is no bridge vmbr0 on this node')
  await expect(panel(page)).not.toContainText('not on this node')
})

test('storages that could not be read: said so, and none is called missing; the VM page, too', async ({ page }) => {
  await page.route(/\/nodes\/node\d\/storage\?content=/, (r) => r.fulfill(NO_ANSWER))
  for (const [url, says] of [['313?panel=add-disk', 'hw-form-add:disk'], ['214?panel=add-disk', 'hw-form-add:disk'], ['313?panel=hw-move&row=rootfs', 'move-form'], ['214?panel=hw-move&row=disk:scsi0', 'move-form']]) {
    await page.goto(`/guests/${url}`)
    await expect(panel(page).getByTestId(says), url).toBeVisible()
    await expect(panel(page), url).toContainText('The storages could not be read.')
    await expect(panel(page), url).not.toContainText(/No other storage|Loading|not on this node/)
  }
})

test('the VM page: bridges that could not be read are not "there is no bridge"; an empty answer still is', async ({ page }) => {
  await page.route(/\/nodes\/node4\/bridges/, (r) => r.fulfill(NO_ANSWER))
  const read = page.waitForResponse((r) => /\/bridges/.test(r.url()))
  await page.goto('/guests/214?panel=hw-edit&row=net:net0')
  await fill(page, { 'hw-net-tag': '20' })
  await read
  await page.waitForLoadState('networkidle')
  await expect(panel(page).getByTestId('hw-net-tag')).toHaveValue('20')
  await expect(panel(page)).not.toContainText(/There is no bridge|not on this node/)
  await expect(panel(page).getByTestId('hw-save')).not.toHaveAttribute('aria-disabled', 'true')
  // a list that was read and does not have it: as before
  await page.unroute(/\/nodes\/node4\/bridges/)
  await page.route(/\/nodes\/node4\/bridges/, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"data":[]}' }))
  await page.goto('/guests/214?panel=hw-edit&row=net:net0')
  await expect(panel(page)).toContainText('(not on this node)')
  await expect(panel(page).getByTestId('hw-notes')).toContainText(/There is no bridge vmbr\d on this node/)
})

// ---- pending ----
test('a running container: what waits shows as pending; revert one, revert all', async ({ page }) => {
  await page.goto('/guests/312')
  await page.getByTestId('header-pending').click()
  await expect(panel(page).getByTestId('pending-bar')).toContainText('3 changes pending They apply when the container restarts.')
  await expect(inPanel(page, 'dns').getByTestId('pending-lines')).toContainText('searchdomain: acme.example → lab.acme.example')
  await inPanel(page, 'features').getByTestId('row-revert').click()
  await expect(panel(page)).toContainText('Drops the pending change to features on ci1; the running values stay.')
  await sends(page, () => panel(page).getByTestId('confirm-submit').click(), 312, 'POST /pending/revert', { keys: ['features'], digest: DIGEST })
  await expect(page.getByTestId('header-pending')).toContainText('2 ')

  // a new one: at once or waiting, as Proxmox says
  await page.goto('/guests/312?panel=console-settings')
  await fill(page, { 'hw-tty': '3' })
  await expect(panel(page)).toContainText('What cannot change while the container runs waits for the next restart and shows as pending.')
  await save(page)()
  await expect(inPanel(page, 'console').getByTestId('pending-lines')).toContainText('tty: 2 → 3')
  await page.goto('/guests/312?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await save(page)()
  await expect(inPanel(page, 'cores').getByTestId('hw-summary')).toContainText('2 cores')
  await expect(inPanel(page, 'cores').getByTestId('pending-lines')).toHaveCount(0)

  await page.goto('/guests/312?panel=pending')
  await panel(page).getByTestId('pending-revert-all').click()
  const c = page.waitForRequest((r) => /pending\/revert$/.test(r.url()))
  await panel(page).getByTestId('confirm-submit').click()
  expect((await c).postDataJSON().keys.sort()).toEqual(['nameserver', 'searchdomain', 'tty'])
  await expect(page.getByTestId('header-pending')).toHaveCount(0)
})

test('a form starts from what is pending, so a second change does not lose the first', async ({ page }) => {
  await page.goto('/guests/312?panel=dns')
  await expect(panel(page).getByTestId('hw-searchdomain')).toHaveValue('lab.acme.example')
  await expect(panel(page).getByTestId('hw-nameserver')).toHaveValue('')
  await fill(page, { 'hw-nameserver': '10.20.0.60' })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { nameserver: ['10.20.0.60'] } })
})

test('Restart now applies them; a detached mount point waits and cannot be changed meanwhile', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await expect(panel(page)).toContainText('mp0 (/var/lib/ci) is taken out of the container at the next restart.')
  await (await typed(page, 'ci1'))()
  await page.goto('/guests/312/resources')
  await expect(row(page, 'mp0').getByTestId('pending-lines')).toHaveText('mp0: removed')
  await expectReason(page, await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-resize'), 'mp0 is removed at the next start: revert that first')
  await page.goto('/guests/312?panel=pending')
  await panel(page).getByTestId('pending-restart').click()
  await expect(panel(page)).toContainText('Shuts the container down and starts it again, so that the pending changes apply.')
  await sends(page, submit(page), 312, 'POST /power', { action: 'reboot' }, 202)
  await expect(page.getByTestId('header-pending')).toHaveCount(0, { timeout: 10_000 })
  await page.goto('/guests/312/resources')
  await expect(row(page, 'unused0')).toBeVisible()
  await expect(row(page, 'features').getByTestId('hw-summary')).toHaveText('None')
})

test('F3: a mount point that waits for the restart is not called detached', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('ci1')
  expect((await sent(page, confirm(page))).status).toBe(200)
  const toast = page.getByTestId('toast').filter({ hasText: 'mp0' }).first()
  await expect(toast).toBeVisible()
  expect((await config(page, 312)).mp0).toContain('mp=/var/lib/ci') // it is mounted still
  await expect(toast).not.toContainText(/^\W*Detached mp0\W*$/)
  await expect(toast).toContainText(/restart|pending/i)
})

test("after a detach the page says what Proxmox's pending answer says", async ({ page }) => {
  const toast = page.getByTestId('toast').filter({ hasText: 'mp0' })
  await mock(page, 'vmid=313&set=mp0:scratch:vm-313-disk-7,mp=/data,size=4G')
  await page.goto('/guests/313?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('wiki1')
  await confirm(page)()
  await expect(toast).toHaveText('Detached mp0')
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('ci1')
  await page.route(/\/volumes\/mp0\/detach$/, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true,"pending":null}' }))
  await confirm(page)()
  await expect(toast).toHaveText('Proxmox accepted the detach of mp0; the pending changes could not be read')
})

test('F7: the mock keeps the time zone of a running container waiting, as Proxmox does', async ({ page }) => {
  await page.goto('/guests/312')
  await (await menuItem(page, 'edit', 'edit-timezone')).click()
  await panel(page).getByTestId('hw-timezone').fill('Europe/Zurich')
  await panel(page).getByTestId('hw-save').click()
  await expect(panel(page).getByTestId('hw-row-timezone').getByTestId('pending-lines')).toContainText('Europe/Zurich')
})

test('F7: nor does the mock apply an option of a mount point of a running container at once', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-edit&row=mp0')
  await panel(page).getByLabel(/backup/i).first().click()
  expect((await sent(page, () => panel(page).getByTestId('hw-save').click())).status).toBe(200)
  await expect(panel(page).getByTestId('hw-row-mp0').getByTestId('pending-chip')).toBeVisible()
})

test('Revert of a row sends only the keys that Overvisor changes', async ({ page }) => {
  await mock(page, 'vmid=312&wait=cmode:shell&wait=tty:4')
  await page.goto('/guests/312?panel=pending')
  await expect(inPanel(page, 'console').getByTestId('pending-lines')).toContainText('cmode: unset → shell')
  await inPanel(page, 'console').getByTestId('row-revert').click()
  await expect(panel(page)).toContainText('Drops the pending change to tty on ci1; the running values stay.')
  await sends(page, confirm(page), 312, 'POST /pending/revert', { keys: ['tty'], digest: DIGEST })
  expect((await pendingOfCt(page, 312)).map((x) => x.key)).toContain('cmode')
})

test('the options start from what is pending; never from an old answer', async ({ page }) => {
  await mock(page, 'vmid=312&wait=hostname:ci2')
  await page.goto('/guests/312?panel=options')
  const name = panel(page).getByRole('textbox', { name: 'Name' })
  await expect(name).toHaveValue('ci2')
  await panel(page).getByRole('textbox', { name: 'Notes' }).fill('Builds')
  await page.route(/\/vms\/node1\/312\/pending$/, (r) => r.fulfill(NO_ANSWER))
  await mock(page, 'vmid=312&wait=hostname:ci3')
  await sends(page, () => panel(page).getByTestId('options-save').click(), 312, 'PUT /options', { description: 'Builds', digest: DIGEST }, 409)
  await expect(name).not.toHaveValue('ci2')
  await expect(panel(page).getByRole('textbox', { name: 'Notes' })).toHaveValue('Builds')
})

test('a pending list that fails does not hold the options back: they do not start from it then', async ({ page }) => {
  await page.goto('/guests/312?panel=options')
  await panel(page).getByRole('textbox', { name: 'Tags' }).fill('lab')
  await page.route(/\/vms\/node1\/312\/pending$/, (r) => r.fulfill(NO_ANSWER))
  await mock(page, 'vmid=312&set=cpuunits:150')
  const click = () => panel(page).getByTestId('options-save').click()
  const failed = page.waitForResponse((r) => /\/312\/pending$/.test(r.url()))
  expect((await sent(page, click)).status).toBe(409)
  await failed
  await expect.poll(async () => (await sent(page, click)).status).toBe(200)
})

test('what was changed in Proxmox and Overvisor never sets is shown, and is reverted there', async ({ page }) => {
  await mock(page, 'vmid=312&wait=entrypoint:/bin/sh&wait=cmode:shell')
  await page.goto('/guests/312?panel=pending')
  for (const id of ['entrypoint', 'console']) await expect(inPanel(page, id).getByTestId('row-revert'), id).toHaveAttribute('aria-disabled', 'true')
  await expect(inPanel(page, 'console').getByTestId('pending-lines')).toContainText('cmode: unset → shell')
  await expect(inPanel(page, 'entrypoint')).toContainText('Overvisor does not change this. Revert it in Proxmox')
  await panel(page).getByTestId('pending-revert-all').click()
  await expect(panel(page)).toContainText('entrypoint, cmode: Overvisor does not change this. Revert it in Proxmox.')
  const c = page.waitForRequest((r) => /pending\/revert$/.test(r.url()))
  await panel(page).getByTestId('confirm-submit').click()
  expect((await c).postDataJSON().keys.sort()).toEqual(['features', 'nameserver', 'searchdomain'])
})

// ---- one save, and a config that changed meanwhile ----
test('two groups, one save: the review lists both and sends one request', async ({ page }) => {
  await page.goto('/guests/313?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await panel(page).getByTestId('panel-close').click()
  await page.getByRole('button', { name: 'Keep for one Save' }).click()
  await expect(page.getByTestId('header-edits')).toContainText('1 unsaved edit ·')
  await (await menuItem(page, 'edit', 'edit-memory')).click()
  await fill(page, { 'hw-memory': '2048' })
  await panel(page).getByTestId('review-open').click()
  await expect(panel(page).getByTestId('review-list')).toContainText('Review 2 changes to wiki1')
  await expect(panel(page).getByTestId('review-list').getByRole('listitem')).toHaveText(['memory: 2048', 'cores: 2'])
  await sends(page, () => panel(page).getByTestId('confirm-submit').click(), 313, 'PUT /resources', { digest: DIGEST, changes: { cores: 2, memory: 2048 } })
})

test("a changed config: nothing is saved, the form keeps what was typed and takes the other person's change", async ({ page }) => {
  await page.goto('/guests/313?panel=cpu')
  await fill(page, { 'hw-cores': '4' })
  await mock(page, 'vmid=313&set=cpulimit:2')
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes: { cores: 4 } }, 409)
  await expect(panel(page).getByTestId('hw-conflict')).toContainText('The configuration changed while you were editing: cpulimit')
  await expect(panel(page).getByTestId('hw-cpulimit')).toHaveValue('2')
  await expect(panel(page).getByTestId('hw-cores')).toHaveValue('4')
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes: { cores: 4 } })
  expect(await config(page, 313)).toMatchObject({ cores: 4, cpulimit: '2' })
  // the options, too
  await page.goto('/guests/313?panel=options')
  await panel(page).getByRole('textbox', { name: 'Name' }).fill('wiki2')
  await mock(page, 'vmid=313&set=tags:lab')
  await sends(page, () => panel(page).getByTestId('options-save').click(), 313, 'PUT /options', { digest: DIGEST, hostname: 'wiki2' }, 409)
  await expect(panel(page).getByTestId('options-error')).toContainText('configuration changed')
  await expect(panel(page).getByRole('textbox', { name: 'Tags' })).toHaveValue('lab')
  await sends(page, () => panel(page).getByTestId('options-save').click(), 313, 'PUT /options', { digest: DIGEST, hostname: 'wiki2' })
})

test('F1: deleting an unused volume sends the digest of the config on screen, so a stale page deletes nothing else', async ({ page }) => {
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-7')
  await page.goto('/guests/313?panel=hw-destroy&row=unused0')
  await expect(panel(page)).toContainText('scratch:vm-313-disk-7 is deleted from the storage.')
  const { digest } = await config(page, 313)
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-8') // another volume has that place now
  await panel(page).getByTestId('confirm-input').fill('wiki1')
  const r = await sent(page, confirm(page))
  expect(r.body).toEqual({ confirm: 'wiki1', digest })
  expect(r.status).toBe(409)
  expect((await config(page, 313)).unused0).toBe('scratch:vm-313-disk-8')
  // nor does the same button when it is pressed again, as long as its text names the first volume
  await page.waitForTimeout(1000)
  const text = await panel(page).innerText()
  const again = panel(page).getByTestId('confirm-submit')
  if (await again.isVisible() && !text.includes('scratch:vm-313-disk-8')) {
    await sent(page, () => again.click())
    expect((await config(page, 313)).unused0).toBe('scratch:vm-313-disk-8')
  }
})

test('F1: a revert sends the digest, too', async ({ page }) => {
  await page.goto('/guests/312?panel=pending')
  const { digest } = await config(page, 312)
  await panel(page).getByTestId('hw-row-features').getByTestId('row-revert').click()
  expect((await sent(page, confirm(page))).body).toEqual({ keys: ['features'], digest })
})

test('F4: after a conflict the confirmation is made again from the new config, or closes: it is not left with a digest that never fits', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('ci1')
  await mock(page, 'vmid=312&set=cpuunits:150')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await page.waitForTimeout(1000) // the page has read the config again
  if (await panel(page).getByTestId('confirm-submit').isVisible()) {
    await panel(page).getByTestId('confirm-input').fill('ci1')
    expect((await sent(page, confirm(page))).status).toBe(200)
  } else await expect(panel(page)).toContainText('The configuration changed')
})

test('F6: pending changes that could not be read again are not used as if they were current', async ({ page }) => {
  await page.goto('/guests/312?panel=dns')
  await expect(panel(page).getByTestId('hw-searchdomain')).toHaveValue('lab.acme.example')
  await panel(page).getByTestId('hw-nameserver').fill('10.20.0.60')
  await page.route(/\/vms\/node1\/312\/pending$/, (r) => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"Proxmox did not answer"}' }))
  await mock(page, 'vmid=312&wait=searchdomain:other.acme.example')
  const again = page.waitForResponse((r) => /\/312\/pending$/.test(r.url()) && r.request().method() === 'GET')
  await panel(page).getByTestId('hw-save').click()
  await again
  await expect(panel(page)).toContainText('The pending changes could not be read')
})

test('S2: a pending change of somebody else is not overwritten while the pending list is still the old one', async ({ page }) => {
  const net0 = (tag) => `net0:name=eth0,bridge=vmbr0,hwaddr=BC:24:11:A7:82:94,ip=dhcp,tag=${tag},type=veth`
  await mock(page, `vmid=312&wait=${net0(10)}`)
  await page.goto('/guests/312?panel=hw-edit&row=net0')
  await expect(panel(page).getByTestId('hw-net-tag')).toHaveValue('10')
  await panel(page).getByTestId('hw-net-rate').fill('5')
  await mock(page, `vmid=312&wait=${net0(30)}`)
  const { digest } = await config(page, 312)
  let answer
  const held = new Promise((go) => { answer = go })
  await page.route(/\/vms\/node1\/312\/pending$/, async (r) => { await held; await r.continue() }) // this answer takes longer than the config's
  const sent = []
  page.on('request', (r) => { if (/\/312\/resources$/.test(r.url())) sent.push(r.postDataJSON()) })
  const again = page.waitForResponse((r) => /\/vms\/node1\/312$/.test(r.url()))
  await panel(page).getByTestId('hw-save').click()
  await again
  await page.waitForTimeout(500)
  await panel(page).getByTestId('hw-save').click({ timeout: 1000 }).catch(() => {}) // not there, or not possible: right
  await page.waitForTimeout(500)
  answer()
  expect(sent.filter((b) => b.digest === digest && b.changes.net0.tag === 10)).toEqual([])
})

/** From now on the pending list of 312 comes with `digest(its own)`, until the answer is given free: { asked, free }. */
const lateList = async (page, digest) => {
  const s = { asked: 0, free: () => { s.on = false }, on: true }
  await page.route(/\/vms\/node1\/312\/pending$/, async (r) => {
    s.asked++
    const answer = await r.fetch()
    const body = await answer.json()
    await r.fulfill({ response: answer, json: s.on ? { ...body, digest: digest(body.digest) } : body })
  })
  return s
}
const READING = 'The configuration changed: reading it again.'

test('S2: while the pending list is of another config, nothing is saved and what is open stays; both are read again', async ({ page }) => {
  await page.goto('/guests/312?panel=hw-edit&row=net0')
  await panel(page).getByTestId('hw-net-rate').fill('5')
  const { digest } = await config(page, 312)
  const list = await lateList(page, () => digest) // the list from before the change
  await mock(page, 'vmid=312&set=cpuunits:150')
  expect((await sent(page, save(page))).status).toBe(409)
  await expect(panel(page).getByTestId('hw-conflict')).toContainText('cpuunits')
  await expect(panel(page).getByTestId('hw-save')).toHaveAttribute('aria-disabled', 'true')
  await expect(panel(page).getByTestId('hw-save-reason')).toHaveText(READING)
  const n = (await writes(page)).length
  await panel(page).getByTestId('hw-save').click({ force: true })
  await panel(page).getByTestId('hw-net-rate').press('Enter')
  expect((await writes(page)).length).toBe(n)
  // with a pause between two readings
  const asked = list.asked
  await page.waitForTimeout(4500)
  expect(list.asked - asked).toBeGreaterThanOrEqual(1)
  expect(list.asked - asked).toBeLessThanOrEqual(2)
  await expect(panel(page).getByTestId('hw-conflict')).toBeVisible()
  await expect(panel(page).getByTestId('hw-net-rate')).toHaveValue('5')
  // by itself, once the list is there
  await mock(page, 'vmid=312&wait=net0:name=eth0,bridge=vmbr0,hwaddr=BC:24:11:A7:82:94,ip=dhcp,tag=30,type=veth')
  list.free()
  await expect(panel(page).getByTestId('hw-net-tag')).toHaveValue('30', { timeout: 10_000 })
  await expect(panel(page).getByTestId('hw-save')).not.toHaveAttribute('aria-disabled', 'true')
  const now = (await config(page, 312)).digest
  const r = await sent(page, save(page))
  expect([r.status, r.body.digest, r.body.changes.net0.tag, r.body.changes.net0.rate]).toEqual([200, now, 30, 5])
  // and then no more
  await expect(panel(page).getByTestId('hw-saved')).toBeVisible()
  await page.waitForTimeout(300)
  const after = list.asked
  await page.waitForTimeout(3500)
  expect(list.asked).toBe(after)
})

test('S2: nor is anything reverted, reviewed or saved in the options from such a list', async ({ page }) => {
  const list = await lateList(page, () => 'f'.repeat(40)) // already when the page is opened
  await page.goto('/guests/312?panel=pending')
  for (const b of [inPanel(page, 'features').getByTestId('row-revert'), panel(page).getByTestId('pending-revert-all')]) {
    await expect(b).toHaveAttribute('aria-disabled', 'true')
    await expect(b).toHaveAccessibleDescription(new RegExp(`^${READING}`))
  }
  await expect(panel(page).getByText(READING)).toHaveCount(1) // said once, not at each row
  await page.goto('/guests/312?panel=options')
  await panel(page).getByRole('textbox', { name: 'Tags' }).fill('lab')
  await expect(panel(page).getByTestId('options-save-reason')).toHaveText(READING)
  await panel(page).getByRole('textbox', { name: 'Tags' }).press('Enter')
  await page.goto('/guests/312?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await panel(page).getByTestId('panel-close').click()
  await page.getByRole('button', { name: 'Keep for one Save' }).click()
  await (await menuItem(page, 'edit', 'edit-memory')).click()
  await fill(page, { 'hw-memory': '3072' })
  await expect(panel(page).getByTestId('review-open-reason')).toHaveText(READING)
  expect(await writes(page)).toEqual([])
  list.free()
  await expect(panel(page).getByTestId('review-open')).not.toHaveAttribute('aria-disabled', 'true', { timeout: 10_000 })
})

test('S2: a pending list without a digest does not stop anything', async ({ page }) => {
  await lateList(page, () => null)
  await page.goto('/guests/312?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await sends(page, save(page), 312, 'PUT /resources', { digest: DIGEST, changes: { cores: 2 } })
  await page.goto('/guests/312?panel=pending')
  await expect(panel(page).getByTestId('pending-revert-all')).not.toHaveAttribute('aria-disabled', 'true')
})

// ---- Remove and Detach while the two differ (T1 of the third look) ----
const LIST = /\/vms\/node1\/312\/pending$/
const NET = (tag) => `wait=net0:name=eth0,bridge=vmbr0,hwaddr=BC:24:11:A7:82:94,ip=dhcp,tag=${tag},type=veth`
const VOLUME = (mp) => `wait=mp0:scratch:vm-312-disk-1,mp=${mp},backup=1,size=40G`

const waiting = async (page, key) => (await (await page.request.get('/api/v1/clusters/acme-lab/vms/node1/312/pending')).json()).data.find((r) => r.key === key)

/** The page as it is when somebody else's waiting change came between the two answers: the config is new, the list is the old one. */
async function between(page, before, after) {
  await mock(page, `vmid=312&${before}`)
  const old = await (await page.request.get('/api/v1/clusters/acme-lab/vms/node1/312/pending')).json()
  await mock(page, `vmid=312&${after}`)
  await page.route(LIST, (r) => r.fulfill({ json: old }))
}
/** Confirms what is open, as far as the page lets a person. */
async function confirms(page) {
  await panel(page).getByTestId('confirm-input').fill('ci1', { timeout: 1500 }).catch(() => {}) // not there, or not possible: right
  await panel(page).getByTestId('confirm-submit').click({ timeout: 1500 }).catch(() => {})
  await page.waitForTimeout(500)
}
const CASES = [
  ['Remove of a network', 'net0', 'row-remove', 'hw-remove', NET(10), NET(30), 'tag=30'],
  ['Detach of a mount point', 'mp0', 'disk-detach', 'hw-detach', VOLUME('/old'), VOLUME('/new'), 'mp=/new'],
]
for (const [what, key, item, url, before, after, theirs] of CASES) {
  test(`T1: ${what} from its menu does not drop a waiting change that the page has not read yet`, async ({ page }) => {
    await between(page, before, after)
    await page.goto('/guests/312/resources')
    await (await rowMenuItem(page, page.getByTestId('ct-table').getByTestId(`hw-row-${key}`), 'row-menu', item)).click({ timeout: 1500 }).catch(() => {})
    await confirms(page)
    expect((await waiting(page, key)).pending ?? 'dropped').toContain(theirs)
  })

  test(`T1: ${what} by its address: nor does this`, async ({ page }) => {
    await between(page, before, after)
    await page.goto(`/guests/312?panel=${url}&row=${key}`)
    await confirms(page)
    expect((await waiting(page, key)).pending ?? 'dropped').toContain(theirs)
  })
}

test('T1: Remove and Detach in a panel wait with the sentence; what drops nothing of the row does not', async ({ page }) => {
  const list = await lateList(page, () => 'f'.repeat(40))
  await page.goto('/guests/312?panel=network')
  await expectReason(page, await rowMenuItem(page, inPanel(page, 'net0'), 'row-menu', 'row-remove'), READING)
  await page.goto('/guests/312?panel=storage')
  const detach = await rowMenuItem(page, inPanel(page, 'mp0'), 'row-menu', 'disk-detach')
  await expectReason(page, detach, READING)
  await detach.click({ force: true })
  await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
  await expect(page.getByTestId('row-menu-menu').getByTestId('disk-resize').getByTestId('menu-item-reason')).toHaveCount(0)
  list.free()
  await expect(detach.getByTestId('menu-item-reason')).toHaveCount(0, { timeout: 10_000 })
  await detach.click()
  await expect(panel(page)).toContainText('mp0 (/var/lib/ci) is taken out')
})

for (const [what, key, url, before, after, says] of [
  ['Remove, nothing of the row waits', 'net0', 'hw-remove', 'set=cpuunits:140', 'set=cpuunits:150', 'last network'],
  ['Detach, a change of the row waits', 'mp0', 'hw-detach', VOLUME('/old'), VOLUME('/new'), 'mp0 (/new) is taken out'],
]) {
  test(`T1: by its address, ${what}: the sentence once, then it opens by itself with what is there now`, async ({ page }) => {
    await between(page, before, after)
    await page.goto(`/guests/312?panel=${url}&row=${key}`)
    await expect(panel(page).getByText(READING)).toHaveCount(1)
    await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
    await page.unroute(LIST)
    await expect(panel(page).getByTestId('confirm-submit')).toBeVisible({ timeout: 10_000 })
    await expect(panel(page)).toContainText(says)
    await expect(panel(page).getByText(READING)).toHaveCount(0)
  })
}

test('T1: what was chosen while Detach waited is not replaced by it', async ({ page }) => {
  const list = await lateList(page, () => 'f'.repeat(40))
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await expect(panel(page).getByText(READING)).toHaveCount(1)
  await (await rowMenuItem(page, inPanel(page, 'mp0'), 'row-menu', 'disk-resize')).click()
  await expect(panel(page).getByTestId('inline-confirm-submit')).toBeVisible()
  list.free()
  await expect.poll(async () => { // the two agree again: Detach is offered
    await page.waitForTimeout(500)
    await inPanel(page, 'mp0').getByTestId('row-menu').click()
    const n = await page.getByTestId('row-menu-menu').getByTestId('disk-detach').getByTestId('menu-item-reason').count()
    await inPanel(page, 'mp0').getByTestId('row-menu').click()
    return n
  }, { timeout: 12_000 }).toBe(0)
  await expect(panel(page).getByTestId('inline-confirm-submit')).toBeVisible()
  await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
})

test('T1: a confirmation that is open stays while the two differ', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=2500')
  await page.goto('/guests/312/resources')
  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-resize')).click()
  await sends(page, submit(page), 312, 'PUT /volumes/mp0/resize', { grow_gb: 10, digest: DIGEST }, 202)
  await panel(page).getByTestId('panel-close').click()
  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-detach')).click()
  await panel(page).getByTestId('confirm-input').fill('ci')
  const list = await lateList(page, () => 'f'.repeat(40))
  await expect(row(page, 'mp0').getByTestId('hw-summary')).toContainText('50.0 GiB', { timeout: 10_000 }) // the task has ended, and the page was read again
  await expect.poll(() => list.asked, { timeout: 10_000 }).toBeGreaterThanOrEqual(2) // read again because they differ
  await expect(panel(page).getByTestId('confirm-input')).toHaveValue('ci')
  await expect(panel(page)).toContainText('mp0 (/var/lib/ci) is taken out')
})

test('while the two differ, a form without a change still says "Nothing changed yet."', async ({ page }) => {
  await lateList(page, () => 'f'.repeat(40))
  await page.goto('/guests/312?panel=cpu')
  await expect(panel(page).getByTestId('hw-save-reason')).toHaveText('Nothing changed yet.')
  await fill(page, { 'hw-cores': '2' })
  await expect(panel(page).getByTestId('hw-save-reason')).toHaveText(READING) // they do differ
})

test('while the two differ, a viewer is told their own reason, not that something is read again', async ({ page }) => {
  await page.request.get('/__mock/session?role=viewer')
  const list = await lateList(page, () => 'f'.repeat(40))
  await page.goto('/guests/312?panel=pending')
  await expect(panel(page).getByTestId('pending-revert-all')).toHaveAccessibleDescription(/Needs overvisor-admins/)
  await expect.poll(() => list.asked, { timeout: 10_000 }).toBeGreaterThanOrEqual(2) // they do differ
  await expect(panel(page).getByText(READING)).toHaveCount(0)
})

// each: where it is confirmed, how it gets there, the name to type, what the digest goes with, and the way to choose again
const CONFIRMATIONS = {
  'deleting an unused volume': { id: 313, first: 'set=unused0:scratch:vm-313-disk-7', url: 'hw-destroy&row=unused0', says: 'scratch:vm-313-disk-7 is deleted', then: 'set=unused0:scratch:vm-313-disk-8', key: 'unused0', name: 'wiki1',
    again: (p) => rowMenuItem(p, inPanel(p, 'unused0'), 'row-menu', 'disk-destroy'), now: 'scratch:vm-313-disk-8 is deleted' },
  'detaching a mount point': { id: 312, url: 'hw-detach&row=mp0', says: 'mp0 (/var/lib/ci)', then: 'set=mp0:scratch:vm-312-disk-1,mp=/srv/ci,size=40G', key: 'mp0', name: 'ci1',
    again: (p) => rowMenuItem(p, inPanel(p, 'mp0'), 'row-menu', 'disk-detach'), now: 'mp0 (/srv/ci)' },
  'removing the last network': { id: 312, url: 'hw-remove&row=net0', says: 'last network', then: 'set=cpuunits:150', key: 'cpuunits', name: 'ci1', again: (p) => rowMenuItem(p, inPanel(p, 'net0'), 'row-menu', 'row-remove'), now: 'last network' },
  'a revert': { id: 312, url: 'pending', open: (p) => inPanel(p, 'dns').getByTestId('row-revert').click(), says: 'nameserver, searchdomain', then: 'set=cpuunits:150', key: 'cpuunits', again: (p) => inPanel(p, 'dns').getByTestId('row-revert'), now: 'nameserver, searchdomain' },
}
for (const [what, c] of Object.entries(CONFIRMATIONS)) {
  test(`changed meanwhile, ${what}: the confirmation closes, one line says so, and the new digest goes only with a new choice`, async ({ page }) => {
    if (c.first) await mock(page, `vmid=${c.id}&${c.first}`)
    await page.goto(`/guests/${c.id}?panel=${c.url}`)
    await c.open?.(page)
    await expect(panel(page)).toContainText(c.says)
    const old = (await config(page, c.id)).digest
    await mock(page, `vmid=${c.id}&${c.then}`)
    if (c.name) await panel(page).getByTestId('confirm-input').fill(c.name)
    const first = await sent(page, confirm(page))
    expect([first.status, first.body.digest]).toEqual([409, old])
    await expect(panel(page).getByTestId('ct-changed')).toHaveText(`The configuration changed meanwhile: ${c.key}. Nothing was done: choose again.`)
    await expect(panel(page).locator('[data-testid=confirm-submit], [data-testid=confirm-input], [data-testid=confirm-error], [data-testid=hw-conflict]')).toHaveCount(0)
    await (await c.again(page)).click()
    await expect(panel(page)).toContainText(c.now)
    await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
    if (c.name) await panel(page).getByTestId('confirm-input').fill(c.name)
    const { digest } = await config(page, c.id)
    const second = await sent(page, confirm(page))
    expect([second.status, second.body.digest]).toEqual([200, digest])
  })
}

test('changed meanwhile, the review of several edits: it closes, the edits stay, and the next review has the new digest', async ({ page }) => {
  await page.goto('/guests/313?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await panel(page).getByTestId('panel-close').click()
  await page.getByRole('button', { name: 'Keep for one Save' }).click()
  await (await menuItem(page, 'edit', 'edit-memory')).click()
  await fill(page, { 'hw-memory': '2048' })
  await panel(page).getByTestId('review-open').click()
  await mock(page, 'vmid=313&set=swap:256')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await expect(panel(page).getByTestId('ct-changed')).toHaveText('The configuration changed meanwhile: swap. Nothing was saved: check your edits and review them again.')
  await expect(panel(page).getByTestId('review-list')).toHaveCount(0)
  await expect(panel(page).getByTestId('hw-conflict')).toHaveCount(0)
  await expect(panel(page).getByTestId('hw-memory')).toHaveValue('2048')
  await expect(panel(page).getByTestId('hw-swap')).toHaveValue('256')
  await panel(page).getByTestId('review-open').click()
  await sends(page, confirm(page), 313, 'PUT /resources', { digest: DIGEST, changes: { cores: 2, memory: 2048 } })
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
})

test('the page is read again while a confirmation is open: it keeps the digest of its text', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=2500')
  await page.goto('/guests/312/resources')
  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-resize')).click()
  await sends(page, submit(page), 312, 'PUT /volumes/mp0/resize', { grow_gb: 10, digest: DIGEST }, 202)
  await panel(page).getByTestId('panel-close').click()
  await (await rowMenuItem(page, row(page, 'mp0'), 'row-menu', 'disk-detach')).click()
  await expect(panel(page)).toContainText('mp0 (/var/lib/ci) is taken out')
  const { digest } = await config(page, 312)
  await expect(row(page, 'mp0').getByTestId('hw-summary')).toContainText('50.0 GiB', { timeout: 10_000 }) // the task has ended, and the page has its config
  expect((await config(page, 312)).digest).not.toBe(digest)
  await panel(page).getByTestId('confirm-input').fill('ci1')
  expect(await sent(page, confirm(page))).toEqual({ body: { confirm: 'ci1', digest }, status: 409 })
})

test('changed meanwhile, and the row is gone: the line is still there', async ({ page }) => {
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-7')
  await page.goto('/guests/313?panel=hw-destroy&row=unused0')
  await panel(page).getByTestId('confirm-input').fill('wiki1')
  await mock(page, 'vmid=313&set=unused0:')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await expect(panel(page)).toContainText('No device unused0 on wiki1.')
  await expect(panel(page).getByTestId('ct-changed')).toContainText('The configuration changed meanwhile: unused0.')
  await panel(page).getByTestId('panel-close').click()
  await page.goto('/guests/313?panel=storage')
  await expect(inPanel(page, 'rootfs')).toBeVisible()
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
})

/** A detach that closed because the config had changed; the line stands in the panel. */
async function changedLine(page) {
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('ci1')
  await mock(page, 'vmid=312&set=cpuunits:150')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await expect(panel(page).getByTestId('ct-changed')).toContainText('cpuunits')
}

test('the line "changed meanwhile" goes with the next action of the row, not only with another confirmation', async ({ page }) => {
  await changedLine(page)
  await (await rowMenuItem(page, inPanel(page, 'mp0'), 'row-menu', 'disk-resize')).click()
  await expect(panel(page).getByTestId('resize-form')).toBeVisible()
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
})

test('the line "changed meanwhile" does not follow into another panel', async ({ page }) => {
  await changedLine(page)
  await panel(page).getByTestId('panel-close').click()
  await (await menuItem(page, 'edit', 'edit-cpu')).click()
  await expect(panel(page).getByTestId('hw-cores')).toBeVisible()
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
})

test('the line "changed meanwhile" goes when a form is saved', async ({ page }) => {
  await page.goto('/guests/313?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await panel(page).getByTestId('panel-close').click()
  await page.getByRole('button', { name: 'Keep for one Save' }).click()
  await (await menuItem(page, 'edit', 'edit-memory')).click()
  await fill(page, { 'hw-memory': '2048' })
  await panel(page).getByTestId('review-open').click()
  await mock(page, 'vmid=313&set=swap:256')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await expect(panel(page).getByTestId('ct-changed')).toContainText('swap')
  await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes: { memory: 2048 } }) // this form alone
  await expect(panel(page).getByTestId('hw-saved')).toBeVisible()
  await expect(panel(page).getByTestId('ct-changed')).toHaveCount(0)
})

test("a VM's confirmation stays after a conflict and says why", async ({ page }) => {
  await page.goto('/guests/214?panel=hw-remove&row=net:net0')
  const name = await page.locator('h1').innerText()
  await expect(panel(page).getByTestId('confirm-submit')).toBeVisible()
  if (await panel(page).getByTestId('confirm-input').isVisible()) await panel(page).getByTestId('confirm-input').fill(name)
  await page.request.get('/__mock/touch?vmid=214')
  const answer = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/214\/hardware$/.test(r.url()))
  await panel(page).getByTestId('confirm-submit').click()
  expect((await answer).status()).toBe(409)
  await expect(panel(page).getByTestId('confirm-error')).toContainText('changed')
  await page.waitForTimeout(500)
  await expect(panel(page).getByTestId('confirm-submit')).toBeVisible()
  await expect(panel(page).getByTestId('confirm-error')).toBeVisible()
})

test('the delete of a VM\'s unused disk sends no digest, which its route refuses', async ({ page }) => {
  await page.goto('/guests/214?panel=hw-detach&row=disk:scsi0')
  const typed = panel(page).getByTestId('confirm-input')
  await typed.fill(await page.locator('h1').innerText())
  const detached = page.waitForResponse((r) => /\/disks\/scsi0\/detach$/.test(r.url()))
  await panel(page).getByTestId('confirm-submit').click()
  expect((await detached).ok()).toBe(true)
  await page.goto('/guests/214/hardware')
  const row = page.getByTestId('hw-table').locator('[data-testid^="hw-row-"][data-testid*="unused"]').first()
  const id = (await row.getAttribute('data-testid')).slice('hw-row-'.length)
  await page.goto(`/guests/214?panel=hw-destroy&row=${id}`)
  const name = await page.locator('h1').innerText()
  await typed.fill(name)
  const sent = page.waitForRequest((r) => r.method() === 'DELETE')
  await panel(page).getByTestId('confirm-submit').click()
  expect((await sent).postDataJSON()).toEqual({ confirm: name })
})

test("Proxmox gives no digest: the API's sentence, and the confirmation closes", async ({ page }) => {
  await page.goto('/guests/312?panel=hw-detach&row=mp0')
  await panel(page).getByTestId('confirm-input').fill('ci1')
  await mock(page, 'vmid=312&nodigest=1')
  expect((await sent(page, confirm(page))).status).toBe(409)
  await expect(panel(page).getByTestId('ct-changed')).toHaveText("Proxmox gave no digest for the container's configuration, so a change by somebody else could not be noticed. Nothing was changed: reload and try again.")
  await expect(panel(page).getByTestId('confirm-submit')).toHaveCount(0)
})

for (const [what, id, url, over, call, body] of [
  ['grow', 312, 'hw-resize&row=mp0', {}, 'PUT /volumes/mp0/resize', { grow_gb: 10 }],
  ['move', 313, 'hw-move&row=rootfs', { 'move-storage': 'local-lvm' }, 'POST /volumes/rootfs/move', { storage: 'local-lvm', delete_source: false }],
]) {
  test(`changed meanwhile, ${what}: the page is read again, and the form sends the digest of what it shows now`, async ({ page }) => {
    await page.goto(`/guests/${id}?panel=${url}`)
    await expect(panel(page).locator('form')).toBeVisible()
    await expect(panel(page)).not.toContainText('Loading')
    await fill(page, over)
    await mock(page, `vmid=${id}&set=cpuunits:150`)
    const again = page.waitForResponse((r) => new RegExp(`/vms/node1/${id}$`).test(r.url()))
    await sends(page, submit(page), id, call, { ...body, digest: DIGEST }, 409)
    await expect(panel(page).getByTestId('inline-error')).toContainText('configuration changed')
    await again
    const { digest } = await config(page, id)
    await expect.poll(async () => (await sent(page, submit(page))).body.digest).toBe(digest)
  })
}

// ---- quotas, which stop an unprivileged container from starting ----
test('quotas: no field, except on a volume that has the option; there it can only be taken off', async ({ page }) => {
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-7')
  for (const p of ['312?panel=add-disk', '313?panel=hw-attach&row=unused0', '312?panel=hw-edit&row=mp0', '312?panel=hw-edit&row=rootfs']) {
    await page.goto(`/guests/${p}`)
    await expect(panel(page).getByTestId('hw-vol-ro'), p).toBeVisible()
    await expect(panel(page), p).not.toContainText(/quota/i)
  }
  await mock(page, 'vmid=313&set=mp0:scratch:vm-313-disk-6,mp=/data,size=4G,quota=1&set=rootfs:san-vm:vm-313-disk-0,size=10G,quota=1')
  for (const key of ['mp0', 'rootfs']) {
    await page.goto(`/guests/313?panel=hw-edit&row=${key}`)
    const box = panel(page).getByLabel('Quotas are not supported by unprivileged containers: this container cannot start until this is off')
    await expect(box).toBeChecked()
    await box.uncheck()
    await box.check() // back as it was: nothing to send
    await expect(panel(page).getByTestId('hw-save')).toHaveAttribute('aria-disabled', 'true')
    await box.uncheck()
    await sends(page, save(page), 313, 'PUT /resources', { digest: DIGEST, changes: { [key]: { quota: null } } })
    expect((await config(page, 313))[key]).not.toContain('quota')
  }
})

test('S3: the mock refuses quota: true in the form of the API: a list with the field', async ({ page }) => {
  const put = async (method, path, data) => (await page.request.fetch(`/api/v1/clusters/acme-lab/cts/node1/313${path}`, { method, data, headers: { 'X-Overvisor-Intent': '1' } })).json()
  const NO = 'Quotas are not supported by unprivileged containers: the container would not start.'
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-7')
  const { digest } = await config(page, 313)
  expect((await put('PUT', '/resources', { digest, changes: { rootfs: { quota: true } } })).detail).toEqual([{ field: 'changes', msg: `Value error, rootfs.quota: ${NO}` }])
  expect((await put('PUT', '/resources', { digest, add_volumes: [{ key: 'mp1', storage: 'scratch', size_gb: 1, mp: '/n', quota: true }] })).detail).toEqual([{ field: 'add_volumes.0.quota', msg: `Value error, ${NO}` }])
  expect((await put('POST', '/volumes/unused0/attach', { key: 'mp1', mp: '/n', quota: true, digest })).detail).toEqual([{ field: 'quota', msg: `Value error, ${NO}` }])
})

test('the mock refuses what the API refuses, in its words', async ({ page }) => {
  const digest = async (id) => (await config(page, id)).digest
  const put = async (id, body) => raw(page, id, 'PUT', '/resources', { digest: await digest(id), ...body })
  const no = (status, error, detail) => ({ status, body: expect.objectContaining({ error, detail }) })
  await mock(page, 'vmid=313&set=unused0:scratch:vm-313-disk-7&set=mp0:scratch:vm-313-disk-6,mp=/data,size=4G')
  const quota = (field, key = '') => no(400, 'bad_request', [{ field, msg: `Value error, ${key}Quotas are not supported by unprivileged containers: the container would not start.` }])
  expect(await put(313, { changes: { mp0: { quota: true } } })).toEqual(quota('changes', 'mp0.quota: '))
  expect(await put(313, { add_volumes: [{ key: 'mp1', storage: 'scratch', size_gb: 1, mp: '/new', quota: true }] })).toEqual(quota('add_volumes.0.quota'))
  expect(await raw(page, 313, 'POST', '/volumes/unused0/attach', { key: 'mp1', mp: '/new', quota: true })).toEqual(quota('quota'))
  expect((await put(313, { changes: { mp0: { quota: null, ro: true } } })).status).toBe(200)
  // one sentence for a key that Overvisor does not change
  await mock(page, 'vmid=312&wait=cmode:shell')
  expect(await raw(page, 312, 'POST', '/pending/revert', { keys: ['cmode'] })).toEqual(no(400, 'bad_request', 'cmode: Overvisor does not change this. Revert it in Proxmox'))
  // a path that is free only after the restart; a volume that is only pending can be changed; a network keeps what the form does not have
  await mock(page, 'vmid=312&wait=mp0:scratch:vm-312-disk-1,mp=/srv/ci,backup=1,size=40G&wait=mp3:scratch:vm-312-disk-3,mp=/later,size=1G&set=net0:name=eth0,bridge=vmbr0,hwaddr=BC:24:11:A7:82:94,ip=dhcp,host-managed=1,type=veth')
  expect(await put(312, { add_volumes: [{ key: 'mp1', storage: 'scratch', size_gb: 1, mp: '/var/lib/ci' }] })).toEqual(no(400, 'bad_request', 'Two volumes are mounted at /var/lib/ci'))
  expect(await put(312, { add_volumes: [{ key: 'mp3', storage: 'scratch', size_gb: 1, mp: '/x' }] })).toEqual(no(409, 'slot_in_use', 'mp3 is in use: pick a free one'))
  expect((await put(312, { changes: { mp3: { ro: true }, net0: { name: 'eth0', bridge: 'vmbr0', ip: 'dhcp', tag: 20 } } })).status).toBe(200)
  expect((await pendingOfCt(page, 312)).find((x) => x.key === 'mp3').pending).toContain('ro=1')
  expect((await config(page, 312)).net0).toContain('host-managed=1')
  // protection comes before the running state
  await mock(page, 'vmid=312&protection=1')
  expect(await raw(page, 312, 'POST', '/volumes/mp0/move', { storage: 'local-lvm', delete_source: false })).toEqual(no(409, 'protected', 'Protection is on: turn it off in Options first'))
  await mock(page, 'vmid=313&disabled=local-lvm')
  expect(await put(313, { add_volumes: [{ key: 'mp1', storage: 'local-lvm', size_gb: 1, mp: '/new' }] })).toEqual(no(409, 'disabled', 'local-lvm is disabled'))
})

// ---- options ----
test('options: name, tags, notes, start at boot, order, protection', async ({ page }) => {
  await page.goto('/guests/313')
  await (await menuItem(page, 'edit', 'edit-options')).click()
  const p = panel(page)
  await p.getByRole('textbox', { name: 'Name' }).fill('wiki.acme')
  await expect(p.getByTestId('options-problem')).toHaveText('Name: letters, digits and - (one DNS label), up to 63')
  await p.getByRole('textbox', { name: 'Name' }).fill('wiki2')
  await p.getByRole('textbox', { name: 'Tags' }).fill('lab wiki')
  await p.getByLabel('Start when its node boots').check()
  await p.getByLabel('Order', { exact: true }).fill('3')
  await p.getByLabel('Up delay (s)').fill('30')
  await p.getByTestId('opt-protection').check()
  await p.getByRole('textbox', { name: 'Notes' }).fill('The wiki')
  await sends(page, () => p.getByTestId('options-save').click(), 313, 'PUT /options', { hostname: 'wiki2', tags: ['lab', 'wiki'], description: 'The wiki', onboot: true, protection: true, startup: { order: 3, up: 30 }, digest: DIGEST })
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('wiki2')
  // protected: every change of a volume says so, the rest is possible
  await page.goto('/guests/313/resources')
  const why = 'Protection is on: turn it off in Options first'
  for (const item of ['row-edit', 'disk-resize', 'disk-move']) { await expectReason(page, await rowMenuItem(page, row(page, 'rootfs'), 'row-menu', item), why); await page.keyboard.press('Escape') }
  await expectReason(page, await menuItem(page, 'add', 'add-disk'), why)
  await page.goto('/guests/313?panel=hw-resize&row=rootfs')
  await expect(panel(page).getByTestId('panel-unavailable')).toHaveText(`Unavailable: ${why}.`)
  await page.goto('/guests/313?panel=memory')
  await expect(panel(page).getByTestId('hw-memory')).toBeVisible()
})

test('a template: only its options, and of these name, tags, notes and protection', async ({ page }) => {
  await page.goto('/guests/314')
  await menuItem(page, 'edit', 'edit-options')
  await expect(page.getByTestId('menu-edit-menu').getByRole('menuitem')).toHaveText(['Options…'])
  await expect(page.getByTestId('menu-add')).toHaveCount(0)
  await page.getByTestId('edit-options').click()
  await expect(panel(page).locator('input, textarea, select')).toHaveCount(4)
  await panel(page).getByRole('textbox', { name: 'Notes' }).fill('Base image')
  await sends(page, () => panel(page).getByTestId('options-save').click(), 314, 'PUT /options', { description: 'Base image', digest: DIGEST })
  await page.goto('/guests/314/resources')
  await expect(page.getByTestId('tab-add-hardware')).toHaveCount(0)
  await expectReason(page, await rowMenuItem(page, row(page, 'memory'), 'row-menu', 'row-edit'), 'Template: only its name, notes, tags and protection can change')
})

// ---- refusals ----
test('what the API refuses is said in its words, and the form stays', async ({ page }) => {
  await page.goto('/guests/313?panel=timezone')
  await fill(page, { 'hw-timezone': 'Europe/Atlantis' })
  for (const [code, says] of [['pve_refused', 'Proxmox refused the change: timezone'], ['write_uncertain', 'The request reached Proxmox but no answer came back. It was not sent again: check the task list before retrying.'],
    ['after_change', 'With this change Overvisor would not manage the container any more. The feature fuse is on. Change it in Proxmox: Options, Features.'], ['protected', 'Protection is on: turn it off in Options first']]) {
    await mock(page, `refuse=${code}`)
    await save(page)()
    await expect(panel(page).getByTestId('hw-error'), code).toHaveText(says)
    await expect(panel(page).getByTestId('hw-timezone')).toHaveValue('Europe/Atlantis')
  }
  // it was started meanwhile: the API's sentence stands alone
  await page.goto('/guests/313?panel=hw-move&row=rootfs')
  await expect(panel(page).getByTestId('move-form')).toBeVisible()
  await expect(panel(page).getByTestId('move-storage')).not.toHaveValue('')
  await mock(page, 'vmid=313&start=1')
  await submit(page)()
  await expect(panel(page).getByTestId('inline-error')).toHaveText('Stop the container to move a volume.')
})

// ---- where nothing is offered ----
test('a container that is not managed has no editor anywhere', async ({ page }) => {
  await page.goto('/guests/315/resources')
  await expect(row(page, 'memory')).toBeVisible()
  await expect(page.locator('[data-testid=row-menu], [data-testid=tab-add-hardware]')).toHaveCount(0)
  for (const m of ['edit', 'add']) {
    await page.getByTestId(`menu-${m}`).click()
    const items = page.getByTestId(`menu-${m}-menu`).getByRole('menuitem')
    for (const i of await items.all()) { await expect(i).toHaveAttribute('aria-disabled', 'true'); await expect(i.getByTestId('menu-item-reason')).toHaveText('Overvisor does not manage this container') }
    await page.keyboard.press('Escape')
  }
  for (const p of ['cpu', 'options', 'pending', 'add-disk', 'hw-edit&row=rootfs', 'hw-detach&row=mp0']) {
    await page.goto(`/guests/315?panel=${p}`)
    await expect(panel(page).getByTestId('panel-unavailable'), p).toHaveText('Unavailable: Overvisor does not manage this container.')
    await expect(panel(page).locator('input, select, textarea')).toHaveCount(0)
  }
  // one that is not managed any more while its page is open
  await page.goto('/guests/313?panel=cpu')
  await expect(panel(page).getByTestId('hw-cores')).toBeVisible()
  await fill(page, { 'hw-cores': '2' })
  await mock(page, 'vmid=313&managed=0')
  await save(page)()
  await expect(panel(page).getByTestId('hw-error')).toHaveText('Overvisor does not change container 313. The feature fuse is on. Change it in Proxmox: Options, Features.')
})

test('while a task holds it and its config cannot be read, no editor; when it can, they are back', async ({ page }) => {
  await mock(page, 'vmid=312&held=config&task=vzrollback')
  await page.goto('/guests/312')
  await expect(page.getByTestId('ct-unreadable')).toBeVisible()
  for (const [m, i] of [['edit', 'edit-cpu'], ['edit', 'edit-options'], ['add', 'add-disk']]) { await expectReason(page, await menuItem(page, m, i), "The container's configuration could not be read"); await page.keyboard.press('Escape') }
  await page.goto('/guests/312?panel=memory')
  await expect(panel(page).getByTestId('panel-unavailable')).toHaveText("Unavailable: The container's configuration could not be read.")
  await mock(page, 'vmid=312&held=0')
  await page.goto('/guests/312?panel=memory')
  await expect(panel(page).getByTestId('hw-memory')).toBeVisible()
})

test('without the pending changes no form opens: it would hide one that waits', async ({ page }) => {
  await page.route(/\/vms\/node1\/312\/pending$/, (r) => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"Proxmox did not answer"}' }))
  await page.goto('/guests/312?panel=dns')
  await expect(panel(page).getByTestId('panel-unavailable')).toHaveText('Unavailable: The pending changes could not be read.')
})

test('the Resources tab says that the pending changes could not be read again', async ({ page }) => {
  await page.goto('/guests/312?panel=cpu')
  await fill(page, { 'hw-cores': '2' })
  await expect(page.getByTestId('pending-unreadable')).toHaveCount(0)
  await page.route(/\/vms\/node1\/312\/pending$/, (r) => r.fulfill(NO_ANSWER))
  expect((await sent(page, save(page))).status).toBe(200)
  await page.waitForTimeout(500)
  await page.locator('[data-testid=panel-close]').click()
  await page.locator('[data-tab=resources]').click()
  await expect(page.getByTestId('pending-unreadable')).toContainText('The pending changes could not be read')
  await expect(row(page, 'cores')).toBeVisible()
})

test('a viewer sees the rows with their own reason, and no form', async ({ page }) => {
  await page.request.get('/__mock/session?role=viewer')
  await page.goto('/guests/312/resources')
  await expectReason(page, await rowMenuItem(page, row(page, 'memory'), 'row-menu', 'row-edit'), 'Needs overvisor-admins')
  await page.goto('/guests/312?panel=cpu')
  await expect(inPanel(page, 'cores')).toBeVisible()
  await expect(panel(page).locator('input, select, textarea')).toHaveCount(0)
})

// ---- the palette, the keyboard, colours, narrow ----
test('the palette opens an editor of a container', async ({ page }) => {
  await page.goto('/guests')
  await expect(page.locator('[data-testid=guest-table] tr[data-vmid="313"]')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox').last().fill('edit dns wiki1')
  await page.getByRole('option').filter({ hasText: 'Edit DNS of wiki1' }).click()
  await expect(panel(page).getByTestId('hw-nameserver')).toBeVisible()
})

test('by keyboard alone: from the row menu to a saved change, and back', async ({ page }) => {
  await page.goto('/guests/313/resources')
  await row(page, 'memory').getByTestId('row-menu').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('row-edit')).toBeFocused()
  await page.keyboard.press('Enter')
  const f = panel(page).getByTestId('hw-memory')
  await expect(f).toBeVisible()
  for (let i = 0; i < 6 && !(await f.evaluate((e) => e === document.activeElement)); i++) await page.keyboard.press('Tab')
  await expect(f).toBeFocused()
  await page.keyboard.press('Control+a')
  await page.keyboard.type('2048') // the field keeps the focus while it is typed in
  await expect(f).toHaveValue('2048')
  await sends(page, () => page.keyboard.press('Enter'), 313, 'PUT /resources', { digest: DIGEST, changes: { memory: 2048 } })
  await expect(panel(page).getByTestId('hw-saved')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(panel(page)).toBeHidden()
  await expect(row(page, 'memory').getByTestId('row-menu')).toBeFocused()
})

const VIEWS = ['312/resources', '312?panel=hw-edit&row=net0', '312?panel=add-disk', '312?panel=hw-edit&row=mp0', '312?panel=pending', '312?panel=nesting', '312?panel=storage', '313?panel=options', '312?panel=hw-detach&row=mp0', '313?panel=hw-move&row=rootfs', '313?panel=hw-edit&row=mp0']
for (const scheme of ['light', 'dark']) {
  for (const width of [1440, 390]) {
    test(`editors, ${scheme} ${width}px: axe finds nothing, nothing sticks out`, async ({ page }) => {
      test.setTimeout(90_000)
      await page.setViewportSize({ width, height: 844 })
      await setTheme(page, scheme)
      await mock(page, 'vmid=313&set=mp0:scratch:vm-313-disk-7,mp=/data,size=4G,quota=1')
      for (const url of VIEWS) {
        await page.goto(`/guests/${url}`)
        await expect(url.includes('panel') ? panel(page).locator('form, [data-testid=pending-bar], [data-testid=hw-rows], [data-testid=hw-group-disks]').first() : row(page, 'memory'), url).toBeVisible()
        if (!url.includes('panel')) await page.waitForTimeout(400) // Console has turned to the main colour
        const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
        expect(violations.map((v) => `${v.id}: ${v.nodes[0].target}`), url).toEqual([])
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), url).toBeLessThanOrEqual(0)
        if (url.includes('panel')) expect(await panel(page).evaluate((d) => [...d.querySelectorAll('[data-scroll-region="y"]')].every((e) => e.scrollWidth <= e.clientWidth)), url).toBe(true)
      }
    })
  }
}
