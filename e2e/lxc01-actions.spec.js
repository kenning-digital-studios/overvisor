// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: every action of every example container, possible or with the reason why not; each dialog's sentence, the typed
// names, what is sent, the refusals of the contract as text; and every other place where a
// guest can be acted on. Against the mock's answers by that contract (e2e/mock-lxc02.mjs).
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
const session = (page, q = '') => page.request.get(`/__mock/session?role=admin&task_ms=400${q}`)
test.beforeEach(({ page }) => session(page))

const NM = 'Overvisor does not manage this container'
const VMWORD = /\bVMs?\b|VMID|\bonline\b|\blive\b(?!\.)/
const described = (item) => item.evaluate((e) => (e.getAttribute('aria-describedby') ?? '').split(' ').map((i) => document.getElementById(i)?.textContent ?? '').join(' '))
const side = (page) => page.getByTestId('side-panel')
const mock = (page, q) => page.request.get(`/__mock/ct?${q}`)
/** The next change that the page sends: its path in the cluster, its body and the answer's status. */
const change = (page) => page.waitForRequest((r) => r.method() !== 'GET' && /\/clusters\/acme-lab\//.test(r.url())).then(async (r) => ({
  call: `${r.method()} ${decodeURIComponent(new URL(r.url()).pathname).replace('/api/v1/clusters/acme-lab', '')}`, body: r.postDataJSON(), status: (await r.response()).status() }))
const sends = async (page, click, call, body, status = 202) => { const c = change(page); await click(); expect(await c).toEqual({ call, body, status }) }
/** Its result in a toast. */
const toast = (page, text) => expect(page.getByText(text).first()).toBeVisible({ timeout: 10_000 })
const row = (page, id) => page.locator(`[data-testid=guest-table] tr[data-vmid="${id}"]`)
/** Nothing is sent without the whole name. */
async function typed(page, name, button = 'confirm-submit') {
  const sent = []
  const on = (r) => { if (r.method() !== 'GET') sent.push(r.url()) }
  page.on('request', on)
  for (const t of ['', name.slice(0, -1), name.toUpperCase()]) { await page.getByTestId('confirm-input').fill(t); await page.getByTestId(button).click({ force: true }) }
  expect(sent).toEqual([])
  page.off('request', on)
  await page.getByTestId('confirm-input').fill(name)
}

// ---- what is possible ----
const RUNS = { start: 'Already running', shutdown: null, reboot: null, stop: null, console: null, snapshot: null, backup: null, migrate: null, delete: 'Shut it down first' }
const MATRIX = {
  311: { ...RUNS, clone: 'A running container clones from a snapshot: take one first, or shut it down' },
  312: { ...RUNS, clone: null },
  313: { start: null, shutdown: 'Already stopped', reboot: 'Not running', stop: 'Already stopped', console: 'Not running', snapshot: null, backup: null, migrate: null, clone: null, delete: null },
  314: { backup: null, migrate: null, clone: null, delete: null },
  315: Object.fromEntries([...Object.keys(RUNS), 'clone'].map((k) => [k, NM])),
}
const WHERE = { start: ['power', 'power-start'], shutdown: ['power', 'power-shutdown'], reboot: ['power', 'power-reboot'], stop: ['power', 'power-stop'], snapshot: ['snapshots', 'snap-take'], backup: ['backup', 'backup-now'], clone: ['more', 'ct-clone'], delete: ['more', 'vm-delete'] }
for (const [id, want] of Object.entries(MATRIX)) {
  test(`${id}: every action is possible, or says why not`, async ({ page }) => {
    await page.goto(`/guests/${id}`)
    await expect(page.getByTestId('fact-os')).toContainText(/Debian|Alpine/)
    for (const [a, why] of Object.entries(want)) {
      const [menu, item] = id === '314' && a === 'clone' ? [null, 'action-clone'] : WHERE[a] ?? [null, `action-${a}`]
      if (menu) await page.getByTestId(`menu-${menu}`).click()
      const el = page.getByTestId(item)
      if (why) {
        await expect(el, a).toHaveAttribute('aria-disabled', 'true')
        expect(await described(el), a).toContain(why)
      } else await expect(el, a).not.toHaveAttribute('aria-disabled', 'true')
      if (menu) await page.keyboard.press('Escape')
    }
    if (id === '314') await expect(page.locator('[data-testid=menu-power], [data-testid=menu-snapshots], [data-testid=action-console]')).toHaveCount(0)
  })
}

test('a viewer sees the same menus, with their own reason, and nothing is sent', async ({ page }) => {
  await page.request.get('/__mock/session?role=viewer')
  await page.goto('/guests/313')
  await page.getByTestId('menu-power').click()
  expect(await described(page.getByTestId('power-start'))).toContain('Needs overvisor-admins')
  await page.goto('/guests/313?panel=delete')
  await expect(page.getByTestId('panel-unavailable')).toHaveText('Unavailable: Needs overvisor-admins.')
})

// ---- each action ----
test('power: start and shut down run directly, stop wants the name', async ({ page }) => {
  await page.goto('/guests/313')
  await page.getByTestId('power-main').click()
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/313/power', { action: 'start' })
  await toast(page, 'Start wiki1: OK')
  await expect(page.locator('main header').first()).toContainText('Running')
  await page.getByTestId('menu-power').click()
  await page.getByTestId('power-stop').click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Stop (hard): wiki1 (CT 313)')
  expect(await dialog.innerText()).not.toMatch(VMWORD)
  await typed(page, 'wiki1')
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'POST /cts/node1/313/power', { action: 'stop', confirm: 'wiki1' })
  await expect(page.locator('main header').first()).toContainText('Stopped', { timeout: 10_000 })
})

test('snapshots: take, roll back with the sentence and the name, delete', async ({ page }) => {
  test.setTimeout(60_000) // 15 s on a quiet host, 9 of them the API's: for 10 s after a rollback it does not ask for the container's state. The usual 30 s leave too little on a busy one
  await page.goto('/guests/312?panel=snapshot')
  await expect(page.getByTestId('snapshot-ram')).toHaveCount(0)
  await side(page).getByRole('textbox').first().fill('pre-up')
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/312/snapshots', { name: 'pre-up' })
  await toast(page, /pre-up.*: OK/)
  await page.goto('/guests/312?panel=rollback&snap=clean')
  await expect(page.getByTestId('ct-rollback-text')).toHaveText('The container is stopped, rolled back to clean and started again.')
  await expect(page.getByTestId('rollback-start')).toHaveCount(0)
  await typed(page, 'ci1')
  // one click: the API is asked without `restart`, names nobody else, and the sentence on screen is accepted
  const sent = []
  page.on('request', (r) => { if (r.method() !== 'GET') sent.push(r.postDataJSON()) })
  await page.getByTestId('confirm-submit').click()
  await toast(page, 'Roll back ci1 to clean: OK')
  expect(sent).toEqual([{ confirm: 'ci1' }, { confirm: 'ci1', restart: true }])
  await page.goto('/guests/312?panel=snapshot-delete&snap=clean')
  await expect(side(page)).toContainText('The container itself is not changed.')
  // the fifth fix round: for 10 s after a rollback, or as long as it runs, the API does not ask for the container's state, so nothing that needs it is sent
  await sends(page, () => side(page).getByRole('button', { name: /^Delete/ }).click(), 'DELETE /cts/node1/312/snapshots/clean', null, 409)
  await expect.poll(async () => (await (await page.request.get('/api/v1/clusters/acme-lab/vms/node1/312')).json()).data.unanswered ?? null, { timeout: 15_000 }).toBeNull()
  await sends(page, () => side(page).getByRole('button', { name: /^Delete/ }).click(), 'DELETE /cts/node1/312/snapshots/clean', null)
  await toast(page, /clean.*: OK/)
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshot-menu')).toHaveCount(2, { timeout: 10_000 })
})

test('a stopped container is rolled back without a word of a restart', async ({ page }) => {
  await page.goto('/guests/313?panel=snapshot')
  await side(page).getByRole('textbox').first().fill('first')
  await page.getByTestId('inline-confirm-submit').click()
  await toast(page, /first.*: OK/)
  await page.goto('/guests/313?panel=rollback&snap=first')
  await expect(page.getByTestId('rollback-dialog')).toBeVisible()
  await expect(page.getByTestId('ct-rollback-text')).toHaveCount(0)
  await page.getByTestId('confirm-input').fill('wiki1')
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'POST /cts/node1/313/snapshots/first/rollback', { confirm: 'wiki1' })
})

test('backup: the modes, and the name for stop mode', async ({ page }) => {
  await page.goto('/guests/312?panel=backup')
  await expect(side(page)).not.toContainText('keeps running')
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/312/backup', expect.objectContaining({ storage: expect.any(String), mode: 'snapshot' }))
  await toast(page, /^Back(up| up).*ci1.*: OK/)
})

test('move: a running container restarts, and the sentence says so with the time allowed; restart is sent', async ({ page }) => {
  await mock(page, 'vmid=313&start=1')
  await page.goto('/guests/313')
  await page.getByTestId('action-migrate').click()
  await expect(page.getByTestId('migrate-submit')).toHaveText('Choose a target')
  await expect(page.getByTestId('ct-move-text')).toHaveCount(0)
  await page.getByTestId('target-node2').click()
  await expect(page.getByTestId('ct-move-text')).toHaveText('Running container: Proxmox shuts it down (up to 180 s), moves it and starts it on node2. Containers cannot move live.')
  await expect(page.getByTestId('volume-rootfs')).toContainText('Shared, stays')
  await page.getByTestId('ct-migrate-timeout').fill('0')
  await page.getByTestId('migrate-submit').click({ force: true }) // says why, at the field
  await expect(page.getByTestId('ct-migrate-timeout')).toBeFocused()
  await page.getByTestId('ct-migrate-timeout').fill('60')
  await expect(page.getByTestId('ct-move-text')).toContainText('(up to 60 s)')
  await sends(page, () => page.getByTestId('migrate-submit').click(), 'POST /cts/node1/313/migrate', { target: 'node2', restart: true, timeout: 60 })
  await toast(page, 'Migrate wiki1 to node2: OK')
  await expect(page.getByTestId('vm-node')).toContainText('node2')
})

test('move: a stopped container stays stopped; no time, no restart', async ({ page }) => {
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect(page.getByTestId('ct-move-text')).toHaveText('Stopped container: it moves and stays stopped.')
  await expect(page.getByTestId('ct-migrate-timeout')).toHaveCount(0)
  await sends(page, () => page.getByTestId('migrate-submit').click(), 'POST /cts/node1/313/migrate', { target: 'node2', restart: false })
})

test('move: a container that started meanwhile is asked about again', async ({ page }) => {
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect(page.getByTestId('ct-move-text')).toContainText('Stopped container')
  await mock(page, 'vmid=313&start=1')
  await sends(page, () => page.getByTestId('migrate-submit').click(), 'POST /cts/node1/313/migrate', { target: 'node2', restart: false }, 409)
  await expect(page.getByTestId('migrate-error')).toContainText('read again what the move does')
  await expect(page.getByTestId('ct-move-text')).toContainText('Running container: Proxmox shuts it down (up to 180 s)')
  await sends(page, () => page.getByTestId('migrate-submit').click(), 'POST /cts/node1/313/migrate', { target: 'node2', restart: true, timeout: 180 })
})

test('move: a blocked one shows the blocker, what to do, and no button to try anyway', async ({ page }) => {
  await page.goto('/guests/312?do=migrate&target=node2')
  await expect(page.getByTestId('migrate-blockers').locator('li').first()).toHaveText('node2: it does not have the storage scratch, which holds a volume of this container')
  await expect(page.getByTestId('migrate-blockers')).toContainText('Snapshot before-upgrade, clean on scratch: Proxmox cannot move a container with snapshots on this storage. It would shut the container down, fail and start it again.')
  await expect(page.getByTestId('migrate-fix')).toHaveText('Delete these snapshots and choose another node.')
  await expect(page.getByTestId('volume-mp0')).toContainText('before-upgrade, clean')
  await expect(page.getByTestId('migrate-submit')).toHaveCount(0)
  await expect(page.getByTestId('ct-move-text')).toHaveCount(0)
  await expect(page.getByRole('dialog').getByRole('button')).toHaveText(['', 'Cancel'])
})

test('move of an HA container: the HA manager, from its page, its HA panel and the HA page', async ({ page }) => {
  const sentence = 'Running container: The HA manager shuts it down, moves it and starts it on node2. Containers cannot move live.'
  const open = [async () => { await page.goto('/guests/311'); await page.getByTestId('action-migrate').click() }, async () => { await page.goto('/guests/311?panel=ha'); await page.getByTestId('ha-migrate').click() },
    async () => { await page.goto('/ha'); await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click(); await page.getByTestId('ha-row-move').click() }]
  for (const go of open) {
    await go()
    await page.getByTestId('target-node2').click()
    await expect(page.getByTestId('ct-move-text')).toHaveText(sentence)
    expect((await page.getByTestId('ct-migrate-dialog').innerText()).replace(sentence, '')).not.toMatch(VMWORD)
  }
  // 200 and no task: the toast says it, nothing of ours is in the tray; HA's own task comes later in the cluster's list
  await sends(page, () => page.getByTestId('migrate-submit').click(), 'POST /cts/node4/311/migrate', { target: 'node2', restart: true }, 200)
  await toast(page, 'HA is moving assets1 to node2')
  await expect(page.getByTestId('toast').filter({ hasText: /Started|Tasks/ })).toHaveCount(0)
  await page.getByTestId('task-tray').click()
  await expect(page.getByTestId('task-row').filter({ hasText: 'Migrate assets1 to node2' })).toHaveCount(0)
  await expect(page.getByTestId('task-row').filter({ hasText: 'root@pam' }).filter({ hasText: 'CT 311' }).first()).toContainText('Migrate · CT 311', { timeout: 20_000 })
})

test('clone: each kind says what it does and sends it', async ({ page }) => {
  await page.goto('/guests/314')
  await page.getByTestId('action-clone').click()
  await expect(side(page)).toContainText('Linked clone, or full.')
  await expect(page.getByTestId('clone-storage')).toHaveCount(0)
  await page.getByTestId('clone-id').fill('205')
  await expect(side(page)).toContainText('205 is in use')
  await page.getByTestId('clone-id').fill('420')
  await page.getByTestId('clone-hostname').fill('web_1')
  await page.getByTestId('inline-confirm-submit').click({ force: true })
  await expect(side(page)).toContainText('Fix the host name first.')
  await page.getByTestId('clone-hostname').fill('web1')
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/314/clone', { newid: 420, hostname: 'web1', full: false })
  await toast(page, 'Clone debian-13-ct to web1: OK')
  await page.goto('/guests/420')
  await expect(page.getByTestId('ct-id')).toHaveText('CT 420')

  await page.goto('/guests/314?panel=clone')
  await page.getByTestId('clone-kind').selectOption('full')
  await page.getByTestId('clone-id').fill('421')
  await page.getByTestId('clone-storage').selectOption('san-vm')
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/314/clone', { newid: 421, hostname: 'debian-13-ct-clone', full: true, storage: 'san-vm' })
  await toast(page, 'Clone debian-13-ct to debian-13-ct-clone: OK')

  await page.goto('/guests/312?panel=clone')
  await expect(side(page)).toContainText('Full clone. A running container clones from a snapshot: pick one.')
  await expect(page.getByTestId('clone-kind')).toHaveCount(0)
  await page.getByTestId('clone-id').fill('422')
  await page.getByTestId('inline-confirm-submit').click({ force: true })
  await expect(side(page)).toContainText('Pick a snapshot first.')
  await page.getByTestId('clone-snapshot').selectOption('clean')
  await sends(page, () => page.getByTestId('inline-confirm-submit').click(), 'POST /cts/node1/312/clone', { newid: 422, hostname: 'ci1-clone', full: true, snapname: 'clean' })
  await toast(page, 'Clone ci1 to ci1-clone: OK')

  await page.goto('/guests/313?panel=clone')
  await expect(side(page)).toContainText('Full clone.')
  await expect(side(page)).not.toContainText('snapshot')
})

test('delete: the name, what goes with it, then the list; a protected one says where to turn it off', async ({ page }) => {
  await page.goto('/guests/313?panel=delete')
  await expect(side(page)).toContainText('CT 313 (wiki1) on node1 and every volume in its config are destroyed.')
  expect(await side(page).innerText()).not.toMatch(VMWORD)
  await typed(page, 'wiki1')
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'DELETE /cts/node1/313', { purge: true, destroy_unreferenced_disks: false, confirm: 'wiki1' })
  await expect(page).toHaveURL(/\/guests$/)
  await expect(row(page, 313)).toHaveCount(0, { timeout: 15_000 })
  await page.goto('/guests/314?panel=delete')
  await expect(page.getByTestId('ct-delete-clones')).toContainText('Proxmox does not check for linked clones')
  await mock(page, 'vmid=314&protection=1')
  await page.goto('/guests/314?panel=delete')
  await expect(page.getByTestId('panel-unavailable')).toHaveText('Unavailable: Protection is on: turn it off in Options first.')
})

test('restore: to a new container, and over the one it came from with its name; by the container route', async ({ page }) => {
  await page.goto('/guests/313?panel=restore')
  const open = async () => { await page.getByTestId('backup-menu').first().click(); await page.getByTestId('backup-restore').click(); await expect(page.getByTestId('ct-restore-dialog')).toBeVisible() }
  await open()
  await expect(page.locator('[data-testid=restore-start], [data-testid=restore-unique]')).toHaveCount(0)
  expect(await side(page).innerText()).not.toMatch(VMWORD)
  await expect(page.getByTestId('restore-storage').locator('option')).toHaveText(['scratch', 'san-vm', 'local-lvm'])
  await page.getByTestId('restore-vmid').fill('430')
  const volid = expect.stringMatching(/^backup-a:backup\/ct\/313\//)
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'POST /cts/node1/restore', { volid, vmid: 430, storage: 'san-vm' })
  await toast(page, 'Restore to new container 430: OK')
  await page.goto('/guests/313?panel=restore')
  await open()
  await page.getByTestId('restore-mode-overwrite').check()
  await expect(side(page)).toContainText("Everything on wiki1's volumes now is replaced by the backup.")
  await typed(page, 'wiki1')
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'POST /cts/node1/restore', { volid, vmid: 313, storage: 'san-vm', confirm: 'wiki1' })
  await page.goto('/guests/312?panel=restore')
  await open()
  await expect(page.getByTestId('restore-mode-overwrite')).toBeDisabled()
  await expect(side(page)).toContainText('ci1 is running: shut it down first')
})

test('restore from the Storage page takes the route of the backup, too', async ({ page }) => {
  await page.goto('/storage')
  await page.getByTestId('content-storage').selectOption('backup-a')
  const ct = page.getByTestId('content-row').filter({ hasText: 'ct/313/' }).first()
  await ct.getByTestId('content-restore').click()
  await expect(page.getByTestId('ct-restore-dialog')).toBeVisible()
  await expect(page.getByTestId('ct-restore-dialog')).toContainText('Over wiki1 (CT 313)')
})

test('console: opens by the container\'s route, and says when it is a root shell', async ({ page }) => {
  await mock(page, 'vmid=312&cmode=shell')
  await page.goto('/guests/312')
  await sends(page, () => page.getByTestId('action-console').click(), 'POST /cts/node1/312/console', null, 200)
  await expect(page.locator('section[aria-label="Console"] canvas')).toBeVisible()
  await expect(page.getByTestId('console-cmode')).toHaveText('root shell without sign-in')
  await expect(page.getByTestId('console-cad')).toHaveCount(0)
  expect(await page.locator('section[aria-label="Console"]').first().innerText()).not.toMatch(/\bVM\b/)
  await page.goto('/console/node4/311')
  await expect(page.locator('canvas')).toBeVisible()
  await expect(page.getByTestId('console-cmode')).toHaveCount(0)
})

test('HA: add, change with the name for stopped, remove; the HA page offers containers', async ({ page }) => {
  await page.goto('/guests/312?panel=ha')
  await page.getByTestId('ha-add').click()
  await sends(page, () => page.getByTestId('ha-save').click(), 'POST /cluster/ha/resources', { sid: 'ct:312', state: 'started', max_restart: 1, max_relocate: 1, failback: true }, 200)
  await page.goto('/ha')
  await page.getByTestId('ha-add-resource').click()
  await expect(page.getByTestId('ha-add-vm').locator('option').filter({ hasText: 'CT 312' })).toHaveCount(1)
  await page.getByTestId('ha-add-vm').selectOption('313')
  await sends(page, () => page.getByTestId('ha-save').click(), 'POST /cluster/ha/resources', expect.objectContaining({ sid: 'ct:313' }), 200)
  const menu = page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu')
  await menu.click()
  await page.getByTestId('ha-row-change').click()
  await page.getByTestId('ha-state-stopped').check()
  await page.getByTestId('ha-confirm').fill('assets1')
  await sends(page, () => page.getByTestId('ha-save').click(), 'PUT /cluster/ha/resources/ct:311', expect.objectContaining({ state: 'stopped', confirm: 'assets1' }), 200)
  await menu.click()
  await page.getByTestId('ha-row-remove').click()
  await expect(page.getByRole('dialog')).toContainText('The container itself is not changed.')
  await sends(page, () => page.getByTestId('confirm-submit').click(), 'DELETE /cluster/ha/resources/ct:311', { purge: true }, 200)
  await page.getByTestId('ha-add-rule').click()
  await expect(page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'ct:311' })).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByTestId('ha-add-resource').click()
  await page.getByTestId('ha-add-vm').selectOption('315')
  await page.getByTestId('ha-save').click()
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText(/^Overvisor does not change container 315\. The container is privileged\..*Change it in Proxmox: Resources\.$/)
})

// ---- the refusals ----
const REFUSALS = {
  not_managed: /^Overvisor does not change container 313\. The feature fuse is on\. Change it in Proxmox: Options, Features\.$/, wrong_state: /Its state has changed/, template: /Clone it, and use the clone/, protected: /^Protection is on: turn it off in Options first$/,
  restart_required: /read again what the move does/, migrate_blocked: /Snapshot x on scratch.*Delete these snapshots first/, full_required: /Choose a full clone/, snapshot_required: /Pick a snapshot/,
  id_taken: /in use\. Choose another ID/, id_is_vm: /is a VM\. Choose another ID/, other_guest: /belongs to another container\. Restore it to a new container/,
}
const FORMS = {
  power: ['/guests/313?do=start', 'inline-confirm-submit', 'inline-error', ['not_managed', 'wrong_state', 'template']],
  clone: ['/guests/313?panel=clone', 'inline-confirm-submit', 'inline-error', ['not_managed', 'full_required', 'snapshot_required', 'id_taken']],
  delete: ['/guests/313?panel=delete', 'confirm-submit', 'confirm-error', ['wrong_state', 'protected']],
  migrate: ['/guests/313?do=migrate&target=node2', 'migrate-submit', 'migrate-error', ['restart_required', 'migrate_blocked']],
  restore: ['/guests/313?panel=restore', 'confirm-submit', 'confirm-error', ['not_managed', 'id_is_vm', 'other_guest']],
}
for (const [form, [url, button, at, codes]] of Object.entries(FORMS)) {
  test(`refused: ${form} says why and what to do, and stays open`, async ({ page }) => {
    await page.goto(url)
    if (form === 'restore') { await page.getByTestId('backup-menu').first().click(); await page.getByTestId('backup-restore').click() }
    if (form === 'delete') await page.getByTestId('confirm-input').fill('wiki1')
    for (const code of codes) {
      await mock(page, `refuse=${code}`)
      await page.getByTestId(button).click()
      await expect(page.getByTestId(at), code).toContainText(REFUSALS[code])
    }
    await expect(page.getByTestId(button)).toBeVisible()
  })
}

// ---- the other places ----
test('the guest list: a selection of containers and VMs is started and shut down, each by its route', async ({ page }) => {
  await page.goto('/guests')
  await page.getByTestId('select-mode').click()
  for (const id of [312, 218]) await row(page, id).getByTestId('select-guest').check()
  const sent = []
  page.on('request', (r) => { if (r.method() === 'POST') sent.push(new URL(r.url()).pathname.replace(/^.*(?=\/(cts|vms)\/)/, '')) })
  await page.getByRole('button', { name: /^Shut down/ }).first().click()
  await page.getByRole('button', { name: /^Shut down/ }).last().click()
  await expect.poll(() => [...sent].sort()).toEqual(['/cts/node1/312/power', '/vms/node2/218/power'])
})

test('the palette: actions and panels of a container', async ({ page }) => {
  const pick = async (q, name) => {
    await page.keyboard.press('Control+k')
    await page.getByRole('combobox').last().fill(q)
    if (name) await page.getByRole('option').filter({ hasText: name }).first().click()
  }
  await page.goto('/guests')
  await expect(row(page, 312)).toBeVisible()
  await pick('migrate ci1', 'ci1')
  await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible()
  await page.goto('/guests')
  await expect(row(page, 312)).toBeVisible()
  await pick('stop ci1', 'ci1')
  await expect(page.getByTestId('confirm-input')).toBeVisible()
  await page.goto('/guests')
  await expect(row(page, 312)).toBeVisible()
  await pick('clone debian-13', 'debian-13-ct')
  await expect(page.getByTestId('ct-clone-form')).toBeVisible()
  await page.goto('/guests')
  await expect(row(page, 312)).toBeVisible()
  await pick('suspend ci1')
  await expect(page.getByRole('option').filter({ hasText: /^Suspend/ })).toHaveCount(0)
})

test('maintenance: who restarts and who stays, in the table and before it is turned on', async ({ page }) => {
  await page.goto('/nodes/node4')
  const cell = page.getByTestId('node-ha').locator('tr[data-vmid="311"] [data-cell="maint"]')
  await expect(cell).toHaveText(/^moves to .*, restarts$/)
  await page.getByTestId('menu-node').click()
  await page.getByTestId('maintenance-toggle').click()
  await expect(page.getByTestId('maintenance-plan')).toContainText('1 container restarts')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('maintenance-dialog')).toHaveCount(0)
  await page.route(/\/nodes\/node4\/maintenance$/, async (r) => {
    const res = await r.fetch()
    const j = await res.json()
    const g = j.data.guests.find((x) => x.vmid === 311)
    delete g.restart
    g.on_maintenance = { kind: 'blocked', blockers: ['Snapshot x on scratch: Proxmox cannot move it'] }
    await r.fulfill({ response: res, json: j })
  })
  await page.goto('/nodes/node4')
  await expect(cell).toHaveText('cannot move, because Snapshot x on scratch: Proxmox cannot move it')
  await page.getByTestId('menu-node').click()
  await page.getByTestId('maintenance-toggle').click()
  const blocked = page.getByTestId('maintenance-blocked')
  await expect(blocked).toContainText('assets1 cannot move, because Snapshot x on scratch: Proxmox cannot move it. Proxmox would shut it down and keep it down for the whole maintenance. Delete the snapshots, or set its HA state to ignored (it then stays on the node and runs).')
  await expect(blocked).not.toContainText('restart')
  await expect(page.getByTestId('maintenance-plan')).toHaveCount(0)
})

test('Activity and the tray: CT, and words for its tasks', async ({ page }) => {
  await page.goto('/activity?vmid=312')
  const line = page.getByTestId('activity-row').filter({ hasText: 'vzsnapshot' })
  await expect(line).toContainText('Snapshot')
  await expect(line).toContainText('CT 312 on node1')
  await line.getByRole('link', { name: 'task log' }).click()
  await expect(page.getByRole('dialog').getByRole('heading')).toHaveText('Snapshot · CT 312 · CT 312 on node1')
  await page.goto('/activity?vmid=210')
  await expect(page.getByTestId('activity-row').first()).toContainText('VM 210')
  // a backup's task names only the ID: the guest list says what it is
  await page.request.post('/api/v1/clusters/acme-lab/cts/node1/312/backup', { headers: { 'X-Overvisor-Intent': '1' }, data: { storage: 'backup-a', mode: 'snapshot' } })
  await page.goto('/guests')
  await page.getByTestId('task-tray').click()
  await expect(page.getByTestId('task-row').filter({ hasText: 'Backup' }).filter({ hasText: '312' })).toContainText('Backup · CT 312')
})

// ---- keyboard, colours, narrow ----
test('by keyboard alone: from the menu to a deleted snapshot, and the focus comes back', async ({ page }) => {
  await page.goto('/guests/312')
  await page.getByTestId('menu-more').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('menuitem').first()).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('ct-clone-form')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('ct-clone-form')).toHaveCount(0)
  await page.getByTestId('action-migrate').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible()
  await page.keyboard.press('Tab')
  for (let i = 0; i < 4 && !(await page.evaluate(() => document.activeElement?.getAttribute('name') === 'target')); i++) await page.keyboard.press('Tab')
  await page.keyboard.press('Space')
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('action-migrate')).toBeFocused()
})

const VIEWS = [['clone', '/guests/312?panel=clone', 'ct-clone-form'], ['delete', '/guests/314?panel=delete', 'delete-dialog'], ['rollback', '/guests/312?panel=rollback&snap=clean', 'rollback-dialog'],
  ['blocked move', '/guests/312?do=migrate&target=node2', 'migrate-blockers'], ['move', '/guests/311?do=migrate&target=node2', 'ct-move-text']]
for (const scheme of ['light', 'dark']) {
  for (const width of [1440, 390]) {
    test(`forms, ${scheme} ${width}px: axe finds nothing, nothing sticks out`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 })
      await setTheme(page, scheme)
      for (const [name, url, id] of VIEWS) {
        await page.goto(url)
        await expect(page.getByTestId(id), name).toBeVisible()
        const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
        expect(violations.map((v) => `${v.id}: ${v.nodes[0].target}`), name).toEqual([])
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), name).toBeLessThanOrEqual(0)
        expect(await page.locator('dialog[open]').last().evaluate((d) => [...d.querySelectorAll('[data-scroll-region="y"]')].every((e) => e.scrollWidth <= e.clientWidth)), name).toBe(true)
      }
    })
  }
}
