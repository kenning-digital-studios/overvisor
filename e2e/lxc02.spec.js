// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2, after its reviews: a dialog belongs to its guest; a form that can
// restart a container reads it again; HA rules, HA settings, HA moves and maintenance say who restarts; what the API refuses for a
// container that is not managed is shown wherever it is offered; and what no test noticed in the review (the breaks at the end).
import { expect, test } from './helpers'

test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
test.beforeEach(({ page }) => page.request.get('/__mock/session?role=admin&task_ms=300'))
const mock = (page, q) => page.request.get(`/__mock/ct?${q}`)
const BLOCK = 'Snapshot x on scratch: Proxmox cannot move a container with snapshots on this storage'
const HA_RESTARTS = 'HA restarts a running container when it moves it.'
/** GET /nodes/node4/maintenance as nodes.py answers it for ct:311. */
const plan = (page, change) => page.route(/\/nodes\/node4\/maintenance$/, async (r) => {
  if (r.request().method() !== 'GET') return r.fallback()
  const res = await r.fetch()
  const j = await res.json()
  change(j.data.guests.find((g) => g.vmid === 311))
  return r.fulfill({ response: res, json: j })
})
const openMaintenance = async (page) => { await page.getByTestId('menu-node').click(); await page.getByTestId('maintenance-toggle').click(); await expect(page.getByTestId('maintenance-dialog')).toBeVisible() }
/** The changes that the page sends from now on. */
const changes = (page) => {
  const out = []
  page.on('request', (r) => { if (r.method() !== 'GET') out.push({ call: `${r.method()} ${decodeURIComponent(new URL(r.url()).pathname).replace('/api/v1/clusters/acme-lab', '')}`, body: r.postDataJSON() }) })
  return out
}
const write = (page, method, path, data) => page.request.fetch(`/api/v1/clusters/acme-lab${path}`, { method, headers: { 'X-Overvisor-Intent': '1' }, data })
/** An HA rule that keeps the running container 311 and the VM 214 (both on node4) together. */
const together = async (page) => expect((await write(page, 'POST', '/cluster/ha/rules', { rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: ['vm:214', 'ct:311'], restart: true })).status()).toBe(200)
/** GET /cts/node1/313/migrate?target=…, held back until its function is called. */
const holdChecks = async (page) => {
  const held = {}
  await page.route(/\/cts\/node1\/313\/migrate\?target=/, async (r) => {
    const to = new URL(r.request().url()).searchParams.get('target')
    await new Promise((go) => { held[to] = go })
    return r.fallback()
  })
  return held
}

// ---- what the review proved ----
test('rollback: a container that was started since the page was read', async ({ page }) => {
  await page.goto('/guests/313?panel=snapshot')
  await page.getByTestId('side-panel').getByRole('textbox').first().fill('first')
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByText(/first.*: OK/).first()).toBeVisible()
  await page.goto('/guests/313/snapshots')
  await expect(page.getByTestId('snapshot-menu')).toHaveCount(1)
  await mock(page, 'vmid=313&start=1')
  await page.waitForTimeout(12_000) // the guest list is read every 10 s and has it running now
  await page.getByTestId('snapshot-menu').click()
  await page.getByTestId('snapshot-rollback').click()
  await expect(page.getByTestId('rollback-dialog')).toBeVisible()
  await expect(page.getByTestId('ct-rollback-text')).toBeVisible()
})

test('maintenance: refused by the API for a blocked container, so it is not offered', async ({ page }) => {
  await plan(page, (g) => { delete g.restart; g.on_maintenance = { kind: 'blocked', blockers: [BLOCK] } })
  await page.goto('/nodes/node4')
  await expect(page.locator('tr[data-vmid="311"] [data-cell="maint"]')).toContainText('cannot move, because')
  await openMaintenance(page)
  await expect(page.getByTestId('confirm-submit')).toHaveAttribute('aria-disabled', 'true')
})

test('maintenance: not to be turned on while the plan, and so who restarts, is not known', async ({ page }) => {
  await page.route(/\/nodes\/node4\/maintenance$/, (r) => (r.request().method() === 'GET' ? r.fulfill({ status: 502, json: { error: 'pve_error', detail: 'no answer' } }) : r.fallback()))
  await page.goto('/nodes/node4')
  await openMaintenance(page)
  await expect(page.getByTestId('confirm-submit')).toHaveAttribute('aria-disabled', 'true')
})

test('HA rule: naming a running container can move it, and the dialog says that it restarts', async ({ page }) => {
  await page.goto('/ha')
  await page.getByTestId('ha-add-rule').click()
  await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'ct:311' }).check()
  await expect(page.getByTestId('rule-dialog')).toContainText(/restarts/)
})

test('HA settings of a container: automatic rebalancing restarts it', async ({ page }) => {
  await page.goto('/guests/312?panel=ha')
  await page.getByTestId('ha-add').click()
  await expect(page.getByTestId('ha-resource-dialog')).toContainText('May be moved by automatic rebalancing')
  await expect(page.getByTestId('ha-resource-dialog')).toContainText(/container restarts|restarts it/)
  await expect(page.getByTestId('ha-resource-dialog')).toContainText('when it comes back: a running container restarts')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0) // the amber sentence is an answer to the API's question (second fix round, 8)
})

test('HA move, answered as the API does: the guests that move along are named', async ({ page }) => {
  await page.route(/\/cts\/node4\/311\/migrate$/, (r) => (r.request().method() === 'POST' ? r.fulfill({ status: 200, json: { requested_node: 'node2', blocking: [], comigrated: ['ct:312'], restart: true } }) : r.fallback()))
  await page.goto('/guests/311?do=migrate&target=node2')
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByText('HA is moving assets1 to node2')).toBeVisible()
  await expect(page.getByText(/ct:312|ci1/).first()).toBeVisible({ timeout: 3000 })
})

test('a dialog does not go along to the next guest', async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-os')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox').last().fill('wiki1')
  await page.getByRole('option').filter({ hasText: 'wiki1' }).first().click()
  await expect(page).toHaveURL(/guests\/313$/)
  await expect(page.getByTestId('ct-id')).toHaveText('CT 313') // the URL is there before the page
  await page.getByTestId('action-migrate').click()
  await page.getByTestId('target-node2').click()
  await expect(page.getByTestId('ct-move-text')).toContainText('Stopped container')
  await page.goBack()
  await expect(page).toHaveURL(/guests\/312$/)
  await expect(page.getByTestId('ct-id')).toHaveText('CT 312')
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0)
})

/** From `first` to the guest `name` by the palette, an action there, and Back: the same page component shows the first guest again. */
const carry = async (page, first, name, open) => {
  await page.goto(`/guests/${first}`)
  await expect(page.getByTestId('action-migrate')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox').last().fill(name)
  await page.getByRole('option').filter({ hasText: name }).first().click()
  await expect(page).not.toHaveURL(new RegExp(`guests/${first}$`))
  await expect(page.getByRole('heading', { level: 1 })).toContainText(name) // the URL is there before the page
  await open()
  await page.goBack()
  await expect(page).toHaveURL(new RegExp(`guests/${first}$`))
}
test("a VM's Reset dialog, then Back to a container: the page still works", async ({ page }) => {
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  await carry(page, 312, 'erp1', async () => { await page.getByTestId('menu-power').click(); await page.getByTestId('power-reset').click(); await expect(page.getByTestId('power-confirm')).toBeVisible() })
  await page.waitForTimeout(500)
  expect(errors).toEqual([])
  await expect(page.getByTestId('ct-id')).toHaveText('CT 312')
})
test('the Migrate dialog, then Back to a container that is not managed: no form', async ({ page }) => {
  await carry(page, 315, 'wiki1', async () => { await page.getByTestId('action-migrate').click(); await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible() })
  await expect(page.getByTestId('ct-id')).toHaveText('CT 315')
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0)
})

// ---- a form reads the container again ----
// `restart: true` accepts the restarts of others too (fourth fix round, point 5), so each click asks without it first
test('rollback: started after the form was read: refused, then the sentence, then restart is sent', async ({ page }) => {
  await write(page, 'POST', '/cts/node1/313/snapshots', { name: 'first' })
  await expect.poll(async () => (await (await write(page, 'GET', '/vms/node1/313')).json()).data.snapshots.length).toBe(2)
  await page.goto('/guests/313?panel=rollback&snap=first')
  await expect(page.getByTestId('rollback-dialog')).toBeVisible()
  await expect(page.getByTestId('ct-rollback-text')).toHaveCount(0)
  await mock(page, 'vmid=313&start=1')
  const sent = changes(page)
  await page.getByTestId('confirm-input').fill('wiki1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toContainText('wiki1 runs now. The container is stopped, rolled back to first and started again. Nothing was changed yet')
  await expect(page.getByTestId('ct-rollback-text')).toBeVisible()
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByText('Roll back wiki1 to first: OK').first()).toBeVisible()
  expect(sent.map((x) => x.body)).toEqual([{ confirm: 'wiki1' }, { confirm: 'wiki1' }, { confirm: 'wiki1', restart: true }])
})

test('rollback: no form until the state is read, and a way to read it again', async ({ page }) => {
  let reads = 0
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshot-menu')).toHaveCount(2)
  await page.route(/\/vms\/node1\/312$/, (r) => (reads++ === 0 ? r.fulfill({ status: 502, json: { error: 'pve_error', detail: 'no answer' } }) : r.fallback()))
  await page.getByTestId('snapshot-menu').first().click()
  await page.getByTestId('snapshot-rollback').click()
  await expect(page.getByTestId('ct-read-error')).toContainText('The state of ci1 could not be read')
  await expect(page.getByTestId('rollback-dialog')).toHaveCount(0)
  await page.getByTestId('ct-read-retry').click()
  await expect(page.getByTestId('ct-rollback-text')).toBeVisible()
})

test('a stop-mode backup has the field for the name, also for a container that was started meanwhile', async ({ page }) => {
  const stopMode = async () => { await page.getByRole('combobox', { name: 'Backup mode' }).selectOption('stop'); await page.getByTestId('inline-confirm-submit').click() }
  // started between the page's read and the form's
  await page.goto('/guests/313')
  await expect(page.getByTestId('fact-os')).toBeVisible()
  await mock(page, 'vmid=313&start=1')
  await page.getByTestId('menu-backup').click()
  await page.getByTestId('backup-now').click()
  const sent = changes(page)
  await stopMode()
  await expect(page.getByTestId('backup-stop-dialog')).toContainText('wiki1 on node1 is shut down, backed up')
  expect(sent).toEqual([])
  await page.getByTestId('confirm-input').fill('wiki1')
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent).toEqual([{ call: 'POST /cts/node1/313/backup', body: expect.objectContaining({ mode: 'stop', confirm: 'wiki1' }) }])
  await expect(page.getByTestId('backup-stop-dialog')).toHaveCount(0)
  // started after the form was read: the API wants the name, and there is a field for it
  await page.request.get('/__mock/session?role=admin&task_ms=300')
  await page.goto('/guests/313?panel=backup')
  await expect(page.getByRole('combobox', { name: 'Backup mode' })).toBeVisible()
  await mock(page, 'vmid=313&start=1')
  await stopMode()
  await expect(page.getByTestId('confirm-input')).toBeVisible()
})

test('what was typed in a form of the side panel does not go along to the next guest', async ({ page }) => {
  await page.goto('/guests/312?panel=backup')
  await page.getByRole('combobox', { name: 'Backup mode' }).selectOption('stop')
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('backup-stop-dialog')).toContainText('ci1')
  await page.evaluate(() => { window.history.pushState({}, '', window.location.pathname.replace('312', '313') + '?panel=backup'); window.dispatchEvent(new PopStateEvent('popstate', { state: {} })) })
  await expect(page.getByTestId('ct-id')).toHaveText('CT 313')
  await expect(page.getByTestId('backup-stop-dialog')).toHaveCount(0)
  await expect(page.getByRole('combobox', { name: 'Backup mode' })).toHaveValue('snapshot')
})

test('an open dialog does not go along to the next guest that could have it: container to container, VM to VM', async ({ page }) => {
  await carry(page, 312, 'wiki1', async () => { await page.getByTestId('action-migrate').click(); await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible() })
  await expect(page.getByTestId('ct-id')).toHaveText('CT 312')
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0)
  await carry(page, 218, 'erp1', async () => { await page.getByTestId('menu-power').click(); await page.getByTestId('power-reset').click(); await expect(page.getByTestId('power-confirm')).toBeVisible() })
  await expect(page.getByRole('heading', { level: 1 })).not.toContainText('erp1')
  await expect(page.getByTestId('menu-power')).toBeVisible()
  await expect(page.getByTestId('power-confirm')).toHaveCount(0)
})

// ---- maintenance ----
test('maintenance: turned off, it says that a running container restarts again', async ({ page }) => {
  await write(page, 'PUT', '/nodes/node4/maintenance', { enable: true })
  await page.goto('/nodes/node4')
  await expect(page.getByTestId('node-header')).toContainText('Maintenance')
  await openMaintenance(page)
  await expect(page.getByTestId('maintenance-back')).toHaveText('HA moves guests back; a running container restarts again.')
  const sent = changes(page)
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent).toEqual([{ call: 'PUT /nodes/node4/maintenance', body: { enable: false } }])
})

test('maintenance: a container that got stuck after the plan was read: the API says why, and the button goes', async ({ page }) => {
  await page.goto('/nodes/node4')
  await openMaintenance(page)
  await expect(page.getByTestId('maintenance-plan')).toContainText('1 container restarts')
  await page.route(/\/nodes\/node4\/maintenance$/, (r) => (r.request().method() === 'GET' ? r.abort() : r.fallback())) // no newer plan
  await mock(page, 'vmid=311&stuck=1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText('assets1 cannot move, because Snapshot x on local-lvm: Proxmox cannot move a container with snapshots on this storage. Proxmox would shut it down and keep it down for the whole maintenance. Delete the snapshots, or set its HA state to ignored (it then stays on the node and runs).')
  await page.unroute(/\/nodes\/node4\/maintenance$/)
  await expect(page.getByTestId('maintenance-blocked')).toContainText('assets1 cannot move, because Snapshot x on local-lvm', { timeout: 15_000 })
  await expect(page.getByTestId('confirm-submit')).toHaveAttribute('aria-disabled', 'true')
})

// ---- HA rules and moves ----
test('HA rule: the sentence when it names a container; restart is accepted only after the API has named who restarts', async ({ page }) => {
  const sent = changes(page)
  await page.goto('/ha')
  const save = async (n) => { await page.getByTestId('rule-save').click(); await expect(page.getByTestId('rule-dialog')).toHaveCount(0); expect(sent).toHaveLength(n); return sent[n - 1] }
  const dialog = page.getByTestId('rule-dialog')
  await page.getByTestId('ha-add-rule').click()
  await page.getByTestId('rule-id').fill('only-vm')
  await dialog.getByRole('checkbox', { name: 'vm:214' }).check()
  await dialog.getByRole('checkbox', { name: 'node4' }).check()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  expect((await save(1)).body).not.toHaveProperty('restart')
  await page.getByTestId('ha-add-rule').click()
  await page.getByTestId('rule-id').fill('with-ct')
  await dialog.getByRole('checkbox', { name: 'ct:311' }).check()
  await dialog.getByRole('checkbox', { name: 'node4' }).check()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(HA_RESTARTS)
  // the container is on node4 already: nothing moves, the API does not ask, and nothing was accepted
  expect(await save(2)).toEqual({ call: 'POST /cluster/ha/rules', body: expect.objectContaining({ resources: ['ct:311'] }) })
  expect(sent[1].body).not.toHaveProperty('restart')
  // to node2 instead: it moves, so the API asks, the name comes, and the same button accepts
  const row = page.locator('[data-rule="with-ct"]')
  await row.getByTestId('ha-rule-menu').click()
  await page.getByTestId('ha-rule-edit').click()
  await dialog.getByRole('checkbox', { name: 'node4' }).uncheck()
  await dialog.getByRole('checkbox', { name: 'node2' }).check()
  await page.getByTestId('rule-save').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await expect(dialog.getByRole('alert')).toHaveText('assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.')
  // that was for this rule: another one is asked about again
  await dialog.getByRole('checkbox', { name: 'node3' }).check()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(HA_RESTARTS)
  await dialog.getByRole('checkbox', { name: 'node3' }).uncheck()
  await dialog.getByRole('checkbox', { name: 'node4' }).check()
  await dialog.getByRole('checkbox', { name: 'node4' }).uncheck()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  expect((await save(4)).body).toMatchObject({ resources: ['ct:311'], nodes: [{ node: 'node2' }], restart: true })
  expect(sent[2].body).not.toHaveProperty('restart')
  // taken out of the rule: HA may move it now, so it is still said
  await row.getByTestId('ha-rule-menu').click()
  await page.getByTestId('ha-rule-edit').click()
  await dialog.getByRole('checkbox', { name: 'vm:214' }).check()
  await dialog.getByRole('checkbox', { name: 'ct:311' }).uncheck()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(HA_RESTARTS)
  const out = (await save(5)).body
  expect(out).toMatchObject({ resources: ['vm:214'] })
  expect(out).not.toHaveProperty('restart')
  await row.getByTestId('ha-rule-menu').click()
  await page.getByTestId('ha-rule-delete').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent[5]).toEqual({ call: 'DELETE /cluster/ha/rules/with-ct', body: null })
  await together(page)
  await page.reload()
  await page.locator('[data-rule="pair"]').getByTestId('ha-rule-menu').click()
  await page.getByTestId('ha-rule-delete').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(HA_RESTARTS)
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent[6]).toEqual({ call: 'DELETE /cluster/ha/rules/pair', body: null }) // moves nothing: not asked
})

test('HA rule: a container that the page did not know of: the API asks, the sentence comes, and the same button accepts', async ({ page }) => {
  await page.goto('/ha')
  await page.getByTestId('ha-add-rule').click()
  await page.keyboard.press('Escape')
  await write(page, 'POST', '/cluster/ha/rules', { rule: 'quiet', type: 'node-affinity', resources: ['vm:214'], nodes: [{ node: 'node4' }] })
  await page.reload()
  const row = page.locator('[data-rule="quiet"]')
  await row.getByTestId('ha-rule-menu').click()
  await page.getByTestId('ha-rule-delete').click()
  await expect(page.getByTestId('rule-delete-dialog')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  // a rule that names a VM only, and since the page was read a container stays with that VM: deleting it lets HA move the container
  await page.route(/\/cluster\/ha\/rules\/quiet$/, (r) => (r.request().postDataJSON()?.restart === true ? r.fallback() : r.fulfill({ status: 409, json: { error: 'restart_required', detail: 'This can make HA move assets1, and it restarts a running container when it moves it. Send restart: true to accept that', containers: [{ sid: 'ct:311', name: 'assets1' }] } })))
  const sent = changes(page)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText('assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.')
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await page.getByTestId('confirm-submit').click()
  await expect(row).toHaveCount(0)
  expect(sent.map((x) => x.body)).toEqual([null, { restart: true }])
})

test('HA rule: a container that cannot move: the reason and what to do, in the API\'s words', async ({ page }) => {
  await mock(page, 'vmid=311&stuck=1')
  await page.goto('/ha')
  await page.getByTestId('ha-add-rule').click()
  await page.getByTestId('rule-id').fill('stuck')
  await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'ct:311' }).check()
  await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'node2' }).check()
  await page.getByTestId('rule-save').click()
  const alert = page.getByTestId('rule-dialog').getByRole('alert')
  await expect(alert).toContainText('assets1: Snapshot x on local-lvm')
  await expect(alert).toContainText('delete the snapshots or leave it out of the rule')
  await expect(alert).not.toContainText('another node')
})

test('HA settings of a container: a change that moves nothing is not asked about, and nothing more is sent than before', async ({ page }) => {
  await page.goto('/ha')
  await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-change').click()
  await expect(page.getByTestId('ha-auto-rebalance-input')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  const sent = changes(page)
  await page.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect.poll(() => sent).toEqual([{ call: 'PUT /cluster/ha/resources/ct:311', body: { auto_rebalance: false, digest: 'f'.repeat(40) } }])
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-change').click()
  await expect(page.getByTestId('ha-resource-dialog')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
})

test('HA move of a VM that takes a running container along: said before, sent, and named afterwards', async ({ page }) => {
  await together(page)
  await page.goto('/ha')
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} HA rules move these with it: assets1 (CT 311, restarts).`)
  const sent = changes(page)
  await page.getByTestId('ha-move-node').selectOption('node2')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: /^HA is moving .* to node2/ })).toContainText('Moves along: assets1 (CT 311, restarts).')
  expect(sent).toEqual([{ call: 'POST /cluster/ha/resources/vm:214/migrate', body: { node: 'node2', restart: true } }])
  // a VM alone: as before
  await page.locator('[data-sid="vm:218"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await expect(page.getByTestId('ha-move-dialog')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent[1]?.body).toEqual({ node: expect.any(String) })
})

test('HA move of a VM: a rule made meanwhile takes a container along: the API asks, and the same button accepts', async ({ page }) => {
  await page.goto('/ha')
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await together(page)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toContainText('assets1 (CT 311) may restart. Nothing was changed yet')
  await expect(page.getByTestId('ha-restart-note')).toContainText(HA_RESTARTS)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'HA is moving' })).toContainText('assets1 (CT 311, restarts)')
})

test("Migrate on a VM's page says so too, from Proxmox's own check", async ({ page }) => {
  await together(page)
  await page.goto('/guests/214?do=migrate&target=node2')
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} HA rules move these with it: assets1 (CT 311, restarts).`)
  await page.goto('/guests/218?do=migrate&target=node3')
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
})

test('a container that HA ignores moves by itself: the sentence of Proxmox, and a task', async ({ page }) => {
  await write(page, 'PUT', '/cluster/ha/resources/ct%3A311', { state: 'ignored', digest: 'f'.repeat(40) })
  await page.goto('/ha')
  await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await page.getByTestId('target-node2').click()
  await expect(page.getByTestId('ct-move-text')).toContainText('Proxmox shuts it down (up to 180 s)')
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByText('Migrate assets1 to node2: OK').first()).toBeVisible()
})

// ---- the second fix round: who goes along, and what HA settings make HA move ----
const RULE = (rule, resources) => ({ rule, type: 'resource-affinity', affinity: 'positive', resources, restart: true })
/** ci1 (CT 312) in HA; two connected rules: assets1 (CT 311) with crm1 (VM 214), and crm1 with ci1. */
const connected = async (page, last = 'snapshots=0') => {
  await mock(page, `vmid=312&${last}`)
  await mock(page, 'vmid=312&node=node4')
  for (const [method, path, body] of [['POST', '/cluster/ha/resources', { sid: 'ct:312', state: 'started' }], ['POST', '/cluster/ha/rules', RULE('pair-a', ['ct:311', 'vm:214'])], ['POST', '/cluster/ha/rules', RULE('pair-b', ['vm:214', 'ct:312'])]]) expect((await write(page, method, path, body)).status()).toBe(200)
}
/** ci1's disks where node2 has them (the example's storage scratch is on node1 only). */
const movable = (page) => mock(page, 'vmid=312&disks=san-vm')

test('move: restart: true is not sent while a container that HA restarts too is not named (two connected rules)', async ({ page }) => {
  await movable(page)
  await connected(page)
  const sent = changes(page)
  await page.goto('/guests/311?do=migrate&target=node2')
  await expect(page.getByTestId('moves-along')).toContainText('crm1 (VM 214)')
  await expect(page.getByTestId('moves-along')).toContainText('ci1 (CT 312, restarts)')
  await expect(page.getByTestId('ct-move-text')).toContainText('Running container: The HA manager shuts it down')
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This restarts assets1 (CT 311), ci1 (CT 312).`)
  await expect(page.getByTestId('placement-warning')).toHaveCount(0) // crm1 moves along: no rule is broken
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'HA is moving assets1 to node2' })).toContainText('Moves along: ci1 (CT 312, restarts), crm1 (VM 214).')
  expect(sent).toEqual([{ call: 'POST /cts/node4/311/migrate', body: { target: 'node2', restart: true } }])
})

test('move: a stopped container that takes a running one along: that one is named, and its restart accepted; who is on the target already is not', async ({ page }) => {
  await movable(page)
  for (const sid of ['ct:312', 'ct:313']) await write(page, 'POST', '/cluster/ha/resources', { sid, state: 'started' })
  await mock(page, 'vmid=312&snapshots=0')
  expect((await write(page, 'POST', '/cluster/ha/rules', RULE('both', ['ct:312', 'ct:313']))).status()).toBe(200)
  const sent = changes(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect(page.getByTestId('ct-move-text')).toHaveText('Stopped container: it moves and stays stopped.')
  await expect(page.getByTestId('moves-along')).toHaveText('HA rules move these with it: ci1 (CT 312, restarts).')
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This restarts ci1 (CT 312).`)
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent).toEqual([{ call: 'POST /cts/node1/313/migrate', body: { target: 'node2', restart: true } }])
  await page.request.get('/__mock/session?role=admin&task_ms=300')
  for (const sid of ['ct:312', 'ct:313']) await write(page, 'POST', '/cluster/ha/resources', { sid, state: 'started' })
  await mock(page, 'vmid=312&node=node2')
  await write(page, 'POST', '/cluster/ha/rules', RULE('both', ['ct:312', 'ct:313']))
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect(page.getByTestId('ct-move-text')).toBeVisible()
  await expect(page.getByTestId('moves-along')).toHaveCount(0)
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
})

test('move: a rule made after the check takes another container along: the API asks, its name comes, and the same button accepts', async ({ page }) => {
  await movable(page)
  const sent = changes(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect(page.getByTestId('ct-move-text')).toHaveText('Stopped container: it moves and stays stopped.')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  for (const sid of ['ct:312', 'ct:313']) await write(page, 'POST', '/cluster/ha/resources', { sid, state: 'started' })
  await mock(page, 'vmid=312&snapshots=0')
  await write(page, 'POST', '/cluster/ha/rules', RULE('both', ['ct:312', 'ct:313']))
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('migrate-error')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This restarts ci1 (CT 312).`)
  await expect(page.getByTestId('ct-move-text')).toHaveText('Stopped container: it moves and stays stopped.')
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent.map((x) => x.body)).toEqual([{ target: 'node2', restart: false }, { target: 'node2', restart: true }])
})

test('move: a container that only the refusal names is named, and its restart accepted for that target only', async ({ page }) => {
  // the check could not know it (its answer stays without anybody); the write asks Proxmox again
  await page.route(/\/cts\/node1\/313\/migrate$/, (r) => (r.request().postDataJSON().restart === true ? r.fallback() : r.fulfill({ status: 409, json: { error: 'restart_required', detail: 'A running container cannot move live. Send restart: true to accept that', containers: [{ sid: 'ct:312', name: 'ci1' }] } })))
  const sent = changes(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This restarts ci1 (CT 312).`)
  await page.getByTestId('target-node3').click()
  await expect(page.getByTestId('ct-move-text')).toBeVisible()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await page.getByTestId('target-node2').click()
  await expect(page.getByTestId('ha-restart-note')).toBeVisible()
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent.map((x) => x.body)).toEqual([{ target: 'node2', restart: false }, { target: 'node2', restart: true }])
})

test("a VM's own Migrate: names all who go along, and sends restart; refused for one that cannot move", async ({ page }) => {
  await movable(page)
  await connected(page)
  const sent = changes(page)
  await page.goto('/guests/214?do=migrate&target=node2')
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} HA rules move these with it: assets1 (CT 311, restarts), ci1 (CT 312, restarts).`)
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  await expect(page.getByTestId('migrate-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent).toEqual([{ call: 'POST /vms/node4/214/migrate', body: expect.objectContaining({ target: 'node2', restart: true }) }])
  // a VM without a container sends what it sent before
  await page.goto('/guests/218?do=migrate&target=node3')
  await expect(page.getByTestId('migrate-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent).toHaveLength(2)
  expect(sent[1].body).not.toHaveProperty('restart')
  await page.request.get('/__mock/session?role=admin&task_ms=300')
  await together(page)
  await mock(page, 'vmid=311&stuck=1')
  await page.goto('/guests/214?do=migrate&target=node2')
  await expect(page.getByTestId('migrate-blockers')).toHaveText('HA moves assets1 along, and it cannot move: Snapshot x on local-lvm: Proxmox cannot move a container with snapshots on this storage')
  await expect(page.getByTestId('migrate-submit')).toHaveAttribute('aria-disabled', 'true')
})

test("a VM's own Migrate: a rule made after the check: the API asks, and the next click accepts", async ({ page }) => {
  const sent = changes(page)
  await page.goto('/guests/214?do=migrate&target=node2')
  await expect(page.getByTestId('migrate-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await together(page)
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('migrate-error')).toHaveText('assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.')
  await expect(page.getByTestId('ha-restart-note')).toContainText(`${HA_RESTARTS} This restarts assets1 (CT 311).`)
  await expect(page.getByTestId('moves-along')).toHaveText('HA rules move these with it: assets1 (CT 311, restarts).') // from a new check: the refusal has no such list
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByText('Migrate crm1 to node2: OK').first()).toBeVisible()
  expect(sent.map((x) => x.body.restart)).toEqual([undefined, true])
})

/** Opens HA settings of `sid` on the HA page. */
const settings = async (page, sid) => { await page.goto('/ha'); await page.locator(`[data-sid="${sid}"]`).getByTestId('ha-row-menu').click(); await page.getByTestId('ha-row-change').click() }
const REFUSED_DIGEST = { digest: 'f'.repeat(40) }
test("HA settings, a VM's: a change that makes HA move a container is asked about, named, and accepted by the next click", async ({ page }) => {
  // erp1 (VM 210, node5) is ignored by HA; once it is not, assets1 (CT 311, node4) has to follow it
  await write(page, 'PUT', '/cluster/ha/resources/vm%3A210', { state: 'ignored', ...REFUSED_DIGEST })
  expect((await write(page, 'POST', '/cluster/ha/rules', { ...RULE('erp', ['vm:210', 'ct:311']), restart: undefined })).status()).toBe(200)
  await settings(page, 'vm:210')
  await page.getByTestId('ha-state-started').check()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  const sent = changes(page)
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await expect(page.getByTestId('ha-resource-dialog').getByRole('alert')).toHaveText('assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.')
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog')).toHaveCount(0)
  expect(sent).toEqual([{ state: 'started' }, { state: 'started', restart: true }].map((b) => ({ call: 'PUT /cluster/ha/resources/vm:210', body: { ...b, ...REFUSED_DIGEST } })))
})
test("HA settings, a container's: the same; one that cannot move is refused with the API's words, once", async ({ page }) => {
  await write(page, 'PUT', '/cluster/ha/resources/ct%3A311', { state: 'ignored', ...REFUSED_DIGEST })
  expect((await write(page, 'POST', '/cluster/ha/rules', { rule: 'pin', type: 'node-affinity', resources: ['ct:311'], nodes: [{ node: 'node2' }], strict: true })).status()).toBe(200)
  await settings(page, 'ct:311')
  await page.getByTestId('ha-state-started').check()
  const sent = changes(page)
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await mock(page, 'vmid=311&stuck=1')
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog').getByRole('alert')).toHaveText('assets1: Snapshot x on local-lvm: Proxmox cannot move a container with snapshots on this storage. HA could not move it; delete the snapshots or let the HA rules keep it on node4')
  expect(sent.map((x) => x.body.restart)).toEqual([undefined, true])
})
test('HA settings: adding a guest to HA is asked about in the same way', async ({ page }) => {
  await write(page, 'POST', '/cluster/ha/rules', { rule: 'pin', type: 'node-affinity', resources: ['ct:312'], nodes: [{ node: 'node2' }], strict: true })
  await movable(page)
  await mock(page, 'vmid=312&snapshots=0')
  await page.goto('/guests/312?panel=ha')
  await page.getByTestId('ha-add').click()
  const sent = changes(page)
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart ci1 (CT 312).`)
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog')).toHaveCount(0)
  expect(sent.map((x) => x.body.restart)).toEqual([undefined, true])
})
test('HA: removing a guest and arming HA are asked about too', async ({ page }) => {
  const asks = (r) => (r.request().postDataJSON()?.restart === true ? r.fulfill({ json: { ok: true } }) : r.fulfill({ status: 409, json: { error: 'restart_required', detail: 'x. Send restart: true to accept that', containers: [{ sid: 'ct:311', name: 'assets1' }] } }))
  await page.route(/\/cluster\/ha\/resources\/vm(%3A|:)214$/, asks)
  await page.route(/\/cluster\/ha\/arm$/, asks)
  const sent = changes(page)
  await page.goto('/ha')
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-remove').click()
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-submit')).toHaveCount(0)
  await page.route(/\/cluster\/ha\/status$/, async (route) => {
    const res = await route.fetch()
    const j = await res.json()
    j.data = [...j.data.filter((x) => x.type !== 'fencing'), { id: 'fencing', type: 'fencing', 'armed-state': 'disarmed', resource_mode: 'ignore', status: 'disarmed' }]
    await route.fulfill({ response: res, json: j })
  })
  await page.reload()
  await page.getByTestId('ha-arm').click()
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart assets1 (CT 311).`)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-submit')).toHaveCount(0)
  expect(sent.map((x) => x.body)).toEqual([{ purge: true }, { purge: true, restart: true }, {}, { restart: true }])
})

test('HA rule: refused for a storage and for snapshots: each reason once, and the advice of the API alone', async ({ page }) => {
  await mock(page, 'vmid=311&stuck=scratch')
  await page.goto('/ha')
  await page.getByTestId('ha-add-rule').click()
  await page.getByTestId('rule-id').fill('stuck')
  await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'ct:311' }).check()
  await page.getByTestId('rule-dialog').getByRole('checkbox', { name: 'node2' }).check()
  await page.getByTestId('rule-save').click()
  await expect(page.getByTestId('rule-dialog').getByRole('alert')).toHaveText('assets1: the storage scratch, which holds a volume of it, is not on node2, where HA may move it; Snapshot x on scratch: Proxmox cannot move a container with snapshots on this storage. HA could not move it; leave it out of the rule')
})

test('a dialog that closes because its guest went to another node says so; one without a dialog does not', async ({ page }) => {
  await page.goto('/guests/311?do=migrate')
  await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible()
  await mock(page, 'vmid=311&node=node2')
  await expect(page.getByTestId('toast').filter({ hasText: 'assets1 is on node2 now; the open dialog was closed' })).toBeVisible({ timeout: 15_000 })
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0)
  await page.reload()
  await expect(page.getByTestId('fact-os')).toBeVisible()
  await mock(page, 'vmid=311&node=node3')
  await expect(page.getByTestId('toast').filter({ hasText: 'the open dialog was closed' })).toHaveCount(0)
  await expect(page.locator('main').getByText('node3').first()).toBeVisible({ timeout: 15_000 })
  await expect(page.getByTestId('toast').filter({ hasText: 'the open dialog was closed' })).toHaveCount(0)
})

// ---- the re-check's breaks 4 to 6 ----
/** The same page component shows another address, as Back and Forward do. */
const goTo = (page, url) => page.evaluate((to) => { window.history.pushState({}, '', to); window.dispatchEvent(new PopStateEvent('popstate', { state: {} })) }, url)
test('4 the node page: a dialog does not go along to the next node', async ({ page }) => {
  await page.goto('/nodes/node4')
  await openMaintenance(page)
  await goTo(page, new URL(page.url()).pathname.replace('node4', 'node2'))
  await expect(page.getByTestId('node-header')).toContainText('node2')
  await expect(page.getByTestId('maintenance-dialog')).toHaveCount(0)
})
test('5 the side panel is its guest\'s only: what was typed for one VM is not there for the next', async ({ page }) => {
  await page.goto('/guests/218?panel=snapshot')
  const name = page.getByTestId('side-panel').getByRole('textbox').first()
  await name.fill('typed-for-218')
  await goTo(page, new URL(page.url()).pathname.replace('218', '210') + '?panel=snapshot')
  await expect(page.getByTestId('side-panel')).toContainText('VM 210')
  await expect(name).toBeVisible()
  await expect(name).not.toHaveValue('typed-for-218')
})
test('6 a container that is not managed any more has no dialog, also one that was open', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=4000')
  // the page reads the container again when its task ends; by then the dialog is open and the container is not managed any more
  await page.goto('/guests/311?panel=snapshot')
  await page.getByTestId('side-panel').getByRole('textbox').first().fill('first')
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('side-panel')).not.toBeVisible()
  await page.getByTestId('action-migrate').click()
  await expect(page.getByTestId('ct-migrate-dialog')).toBeVisible()
  await mock(page, 'vmid=311&managed=0')
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0, { timeout: 15_000 })
  await expect(page.getByTestId('ct-id')).toHaveText('CT 311')
})

// ---- a container that is not managed, outside its own page: offered, refused, the reasons shown (decided: second note, 6) ----
const REASONS = "Overvisor does not change container 315. The container is privileged. Proxmox can change that only with a restore of its backup as an unprivileged container. mp0 is the node's directory /srv/media. Change it in Proxmox: Resources."
test('not managed, bulk power: sent, refused, and the toast has the reasons until it is closed', async ({ page }) => {
  const sent = changes(page)
  await page.goto('/guests')
  await page.getByTestId('select-mode').click()
  for (const id of [312, 315]) await page.locator('tr', { has: page.locator(`a[href$="/guests/${id}"]`) }).getByTestId('select-guest').check()
  await page.getByRole('button', { name: /^Shut down/ }).first().click()
  await page.getByRole('button', { name: /^Shut down/ }).last().click()
  const toast = page.locator('[data-testid=toast][data-tone=error]')
  await expect(toast).toContainText('1 not started')
  await expect(toast).toContainText(`media1: ${REASONS}`)
  expect(sent.map((x) => x.call).sort()).toEqual(['POST /cts/node1/312/power', 'POST /cts/node1/315/power'])
  await expect(page.getByTestId('bulk-count')).toHaveText('1 selected') // the refused one stays selected
})
test('not managed, HA: adding it and moving it are refused with the reasons', async ({ page }) => {
  await page.goto('/ha')
  await page.getByTestId('ha-add-resource').click()
  await page.getByTestId('ha-add-vm').selectOption('315')
  await page.getByTestId('ha-save').click()
  await expect(page.getByTestId('ha-resource-dialog').getByRole('alert')).toHaveText(REASONS)
})
test('not managed, the Held card: Start is refused with the reasons', async ({ page }) => {
  await page.request.get('/__mock/held?ct=1')
  await page.route(/\/cts\/node\d\/313\/power$/, (r) => r.fulfill({ status: 409, json: { error: 'not_managed', detail: REASONS, blocks: [{ code: 'privileged', key: 'unprivileged', text: 'The container is privileged. Proxmox can change that only with a restore of its backup as an unprivileged container.', pending: false }] } }))
  await page.goto('/c/acme-lab')
  const held = page.getByTestId('held-row').filter({ hasText: 'wiki1' })
  await held.getByTestId('held-start').click()
  await page.getByTestId('held-confirm').getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('held-confirm').getByTestId('inline-error')).toHaveText(REASONS)
})
test('not managed, restore over it from the Storage page: refused with the reasons', async ({ page }) => {
  await page.route(/\/cts\/node\d\/restore$/, (r) => r.fulfill({ status: 409, json: { error: 'not_managed', detail: REASONS, blocks: [] } }))
  await page.goto('/storage')
  await page.getByTestId('content-storage').selectOption('backup-a')
  await page.getByTestId('content-row').filter({ hasText: 'ct/313/' }).first().getByTestId('content-restore').click()
  await page.getByTestId('restore-mode-overwrite').check()
  await page.getByTestId('confirm-input').fill('wiki1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText(REASONS)
})

test('restore over a protected container is not offered on the Storage page', async ({ page }) => {
  await mock(page, 'vmid=313&protection=1')
  await page.goto('/storage')
  await page.getByTestId('content-storage').selectOption('backup-a')
  await page.getByTestId('content-row').filter({ hasText: 'ct/313/' }).first().getByTestId('content-restore').click()
  await expect(page.getByTestId('ct-restore-dialog')).toContainText('unavailable: Protection is on: turn it off in Options first')
  await expect(page.getByTestId('restore-mode-overwrite')).toBeDisabled()
})

test("the container's Activity tab has words for its tasks; a VM's has not changed", async ({ page }) => {
  await page.goto('/guests/312/activity')
  await expect(page.getByTestId('vm-activity-row').filter({ hasText: 'vzsnapshot' }).first()).toContainText('Snapshot vzsnapshot')
  await write(page, 'POST', '/vms/node2/218/snapshots', { name: 'before' })
  await page.goto('/guests/218/activity')
  await expect(page.getByTestId('vm-activity-row').filter({ hasText: 'qmsnapshot' }).first()).not.toContainText('Snapshot')
})

test('390 px: the volumes of a move keep their names whole and show all of the status', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/guests/312?do=migrate&target=node2')
  const row = page.getByTestId('volume-mp0')
  await expect(row).toBeVisible()
  const cut = await row.evaluate((tr) => {
    const box = tr.closest('[data-scroll-region]')
    const name = [...tr.querySelectorAll('span')].find((e) => e.textContent === 'scratch:vm-312-disk-1')
    return { scrolls: box.scrollWidth - box.clientWidth, lines: Math.round(name.getBoundingClientRect().height / parseFloat(getComputedStyle(name).lineHeight)) }
  })
  expect(cut).toEqual({ scrolls: 0, lines: 1 })
  await expect(row.getByText('Local, copied').locator('visible=true')).toHaveCount(1)
})

// ---- the seven breaks that no test noticed ----
test('1 a move is not sent before its check is in', async ({ page }) => {
  const held = await holdChecks(page)
  const sent = changes(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect.poll(() => Object.keys(held)).toEqual(['node2'])
  await page.getByTestId('migrate-submit').click({ force: true })
  await page.waitForTimeout(300)
  expect(sent).toEqual([])
  held.node2()
  await expect(page.getByTestId('ct-move-text')).toBeVisible()
  await expect(page.getByTestId('migrate-submit')).not.toHaveAttribute('aria-disabled', 'true')
})
test('2 a late check of the previous target is not taken for the new one', async ({ page }) => {
  const held = await holdChecks(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect.poll(() => Object.keys(held)).toEqual(['node2'])
  await page.getByTestId('target-node3').click()
  await expect.poll(() => Object.keys(held)).toEqual(['node2', 'node3'])
  const late = page.waitForResponse(/target=node2/)
  held.node2()
  await (await late).finished()
  await page.waitForTimeout(200)
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'checking')
  held.node3()
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
})
test('3 a move that breaks an HA rule is confirmed first', async ({ page }) => {
  await together(page)
  // HA ignores crm1, so it stays behind on node4: the rule is really broken
  expect((await write(page, 'PUT', '/cluster/ha/resources/vm%3A214', { state: 'ignored', digest: 'f'.repeat(40) })).status()).toBe(200)
  const sent = changes(page)
  await page.goto('/guests/311?do=migrate&target=node2')
  await expect(page.getByTestId('placement-warning')).toContainText('pair: Breaks resource-affinity rule "pair": it keeps this guest with vm:214 (crm1) on node4')
  await expect(page.getByTestId('target-node2')).not.toContainText('Breaks') // the cards do not know who moves along
  await expect(page.getByTestId('ct-move-text')).toBeVisible()
  await page.getByTestId('migrate-submit').click({ force: true })
  await expect(page.getByTestId('ack-violation')).toBeFocused()
  expect(sent).toEqual([])
  await page.getByTestId('ack-violation').check()
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent).toHaveLength(1)
})
test('the clone form names the fixed address that the clone keeps; from a snapshot it names none; for DHCP it says nothing', async ({ page }) => {
  const SNAP = 'The clone gets the network settings of the snapshot: check its address before it starts.'
  await page.goto('/guests/313?panel=clone')
  await expect(page.getByTestId('clone-address')).toHaveText('The clone gets the fixed address 10.20.0.83 too: change it there before it starts.')
  await page.goto('/guests/312?panel=clone') // it runs: it clones from a snapshot only
  await expect(page.getByTestId('clone-address')).toHaveText(SNAP)
  await page.goto('/guests/314?panel=clone')
  await expect(page.getByTestId('ct-clone-form')).toBeVisible()
  await expect(page.getByTestId('clone-address')).toHaveCount(0)
})

test('4 a linked clone does not send the storage that was chosen for a full one', async ({ page }) => {
  const sent = changes(page)
  await page.goto('/guests/314?panel=clone')
  await page.getByTestId('clone-kind').selectOption('full')
  await page.getByTestId('clone-storage').selectOption('san-vm')
  await page.getByTestId('clone-kind').selectOption('linked')
  await page.getByTestId('clone-id').fill('440')
  await page.getByTestId('inline-confirm-submit').click()
  await expect.poll(() => sent).toEqual([{ call: 'POST /cts/node1/314/clone', body: { newid: 440, hostname: 'debian-13-ct-clone', full: false } }])
})
test('5 an answer without a task is not a task: no "Started", no row, and no error', async ({ page }) => {
  await page.goto('/guests/311?do=migrate&target=node2')
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('toast').filter({ hasText: 'HA is moving assets1 to node2' })).toBeVisible()
  await expect(page.getByTestId('ct-migrate-dialog')).toHaveCount(0)
  await expect(page.getByTestId('toast').filter({ hasText: 'Started' })).toHaveCount(0)
  await page.getByTestId('task-tray').click()
  await expect(page.getByTestId('task-row').filter({ hasText: 'Migrate assets1' })).toHaveCount(0)
})
test('6 the backup is read through the storage that was chosen', async ({ page }) => {
  const sent = changes(page)
  await page.goto('/guests/313?panel=restore')
  await page.getByTestId('backup-menu').first().click()
  await page.getByTestId('backup-restore').click()
  const via = page.getByTestId('restore-via')
  const now = await via.inputValue()
  const other = (await via.locator('option:not([disabled])').evaluateAll((o) => o.map((x) => x.value))).find((v) => v !== now)
  await via.selectOption(other)
  await page.getByTestId('restore-vmid').fill('441')
  await page.getByTestId('confirm-submit').click()
  await expect.poll(() => sent.map((x) => x.body.volid.split(':')[0])).toEqual([other])
})
for (const role of ['viewer', 'admin-nowrites']) {
  test(`7 ${role}: a link to the clone form gives the reason, no form`, async ({ page }) => {
    await page.request.get(`/__mock/session?role=${role}`)
    await page.goto('/guests/313?panel=clone')
    await expect(page.getByTestId('panel-unavailable')).toContainText('Unavailable:')
    await expect(page.getByTestId('ct-clone-form')).toHaveCount(0)
  })
}

// ---- the third fix round ----
const AGAIN = /do it again to accept that/
/** The API asks for ci1 whatever is sent: what the dialog says after its target or form was changed is looked at. */
const asksAlways = (page, url) => page.route(url, (r) => (r.request().method() === 'GET' ? r.fallback() : r.fulfill({ status: 409, json: { error: 'restart_required', detail: 'x. Send restart: true to accept that', containers: [{ sid: 'ct:312', name: 'ci1' }] } })))

test('a VM\'s Migrate: "do it again to accept that" does not stay for another target', async ({ page }) => {
  await asksAlways(page, /\/vms\/node4\/214\/migrate/)
  await page.goto('/guests/214?do=migrate&target=node2')
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('migrate-error')).toHaveText(AGAIN)
  await page.getByTestId('target-node3').click()
  await expect(page.getByTestId('migrate-submit')).toHaveText('Migrate to node3')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(page.getByTestId('migrate-error')).toHaveCount(0)
})
test('HA settings: "do it again to accept that" does not stay for a changed form', async ({ page }) => {
  await asksAlways(page, /\/cluster\/ha\/resources\/ct(%3A|:)311$/)
  await page.goto('/ha')
  await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-change').click()
  const dialog = page.getByTestId('ha-resource-dialog')
  await page.getByTestId('ha-auto-rebalance-input').uncheck()
  await page.getByTestId('ha-save').click()
  await expect(dialog.getByRole('alert')).toHaveText(AGAIN)
  await page.getByTestId('ha-state-ignored').check()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(dialog.getByText(AGAIN)).toHaveCount(0)
})
test('a rule, and the HA move of a VM: the same; back to what was asked about, it is true again', async ({ page }) => {
  await asksAlways(page, /\/cluster\/ha\/(rules|resources\/vm(%3A|:)214\/migrate)$/)
  await page.goto('/ha')
  await page.getByTestId('ha-add-rule').click()
  const rule = page.getByTestId('rule-dialog')
  await page.getByTestId('rule-id').fill('any')
  await rule.getByRole('checkbox', { name: 'vm:214' }).check()
  await page.getByTestId('rule-save').click()
  await expect(rule.getByRole('alert')).toHaveText(AGAIN)
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This may restart ci1 (CT 312).`)
  await rule.getByRole('checkbox', { name: 'node2' }).check()
  await expect(rule.getByText(AGAIN)).toHaveCount(0)
  await rule.getByRole('checkbox', { name: 'node2' }).uncheck()
  await expect(rule.getByRole('alert')).toHaveText(AGAIN)
  await page.keyboard.press('Escape')
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await page.getByTestId('ha-move-node').selectOption('node2')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText(AGAIN)
  await expect(page.getByTestId('ha-restart-note')).toHaveText(`${HA_RESTARTS} This restarts ci1 (CT 312).`) // a move that was asked for
  await page.getByTestId('ha-move-node').selectOption('node3')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(page.getByTestId('confirm-error')).toHaveCount(0)
})

test('HA move of a VM: who goes along to the node chosen before is not taken for the new one, and nothing is accepted for it', async ({ page }) => {
  await together(page)
  let go = () => {}
  await page.route(/\/vms\/node4\/214\/migrate\?target=node3/, async (r) => { await new Promise((ok) => { go = ok }); return r.fallback() })
  await page.goto('/ha')
  await page.locator('[data-sid="vm:214"]').getByTestId('ha-row-menu').click()
  await page.getByTestId('ha-row-move').click()
  await page.getByTestId('ha-move-node').selectOption('node2')
  await expect(page.getByTestId('moves-along')).toBeVisible()
  await page.getByTestId('ha-move-node').selectOption('node3')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(page.getByTestId('moves-along')).toHaveCount(0)
  const sent = changes(page)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText(AGAIN)
  expect(sent.map((x) => x.body)).toEqual([{ node: 'node3' }])
  go()
})

test('the HA rule warning: not while the check runs, not for a partner that moves along, and for one that stays behind', async ({ page }) => {
  await write(page, 'POST', '/cluster/ha/resources', { sid: 'ct:313', state: 'stopped' })
  expect((await write(page, 'POST', '/cluster/ha/rules', RULE('stay', ['ct:313', 'vm:224']))).status()).toBe(200) // db1's mate on node1
  const held = await holdChecks(page)
  await page.goto('/guests/313?do=migrate&target=node2')
  await expect.poll(() => Object.keys(held)).toEqual(['node2'])
  await expect(page.getByTestId('migrate-check')).toHaveAttribute('data-state', 'checking')
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  held.node2()
  await expect(page.getByTestId('moves-along')).toContainText('(VM 224)')
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  await write(page, 'PUT', '/cluster/ha/resources/vm%3A224', { state: 'ignored', digest: 'f'.repeat(40) })
  await page.getByTestId('target-node3').click()
  await expect.poll(() => Object.keys(held)).toEqual(['node2', 'node3'])
  await expect(page.getByTestId('placement-warning')).toHaveCount(0)
  held.node3()
  await expect(page.getByTestId('placement-warning')).toContainText('vm:224')
})
test('the HA rule warning: a yes to some rules is no yes to others', async ({ page }) => {
  await together(page)
  await write(page, 'POST', '/cluster/ha/rules', { rule: 'crm-nodes', type: 'node-affinity', resources: ['vm:214'], nodes: [{ node: 'node3' }, { node: 'node4' }], strict: false })
  // the first check does not know yet that assets1 moves along; the one after the API's question does
  let checks = 0
  await page.route(/\/vms\/node4\/214\/migrate\?target=node2/, async (r) => {
    if (checks++) return r.fallback()
    const res = await r.fetch()
    const j = await res.json()
    j.data.along = []
    return r.fulfill({ response: res, json: j })
  })
  const sent = changes(page)
  await page.goto('/guests/214?do=migrate&target=node2')
  await expect(page.getByTestId('placement-warning')).toContainText('breaks 2 HA rules')
  await page.getByTestId('ack-violation').check()
  await page.getByTestId('migrate-submit').click()
  await expect(page.getByTestId('placement-warning')).toContainText('breaks an HA rule')
  await expect(page.getByTestId('placement-warning')).toContainText('crm-nodes')
  await expect(page.getByTestId('ack-violation')).not.toBeChecked()
  await page.getByTestId('migrate-submit').click({ force: true })
  expect(sent.map((x) => x.body.restart)).toEqual([undefined])
  await page.getByTestId('ack-violation').check()
  await page.getByTestId('migrate-submit').click()
  await expect.poll(() => sent.map((x) => x.body.restart)).toEqual([undefined, true])
})

// ---- power: what HA is asked for changes, and a container that must stay with this guest, or away from it, moves ----
const DIGEST = { digest: 'f'.repeat(40) }
const MAY = `${HA_RESTARTS} This may restart assets1 (CT 311).`
/** wiki1 (CT 313, node1) is in HA as stopped; assets1 (CT 311, node4) has to stay with it: a start brings it to node1. */
const startMoves = async (page, sid = 'ct:313') => {
  if (sid === 'ct:313') expect((await write(page, 'POST', '/cluster/ha/resources', { sid, state: 'stopped' })).status()).toBe(200)
  else await page.request.get(`/__mock/ha?vmid=${sid.slice(3)}&state=stopped`)
  expect((await write(page, 'POST', '/cluster/ha/rules', { ...RULE('follow', [sid, 'ct:311']), restart: undefined })).status()).toBe(200)
}
/** assets1 prefers node2, but not while `sid` runs there: it goes to node2 when that guest stops. */
const stopMoves = async (page, sid) => {
  for (const r of [{ rule: 'away', type: 'resource-affinity', affinity: 'negative', resources: [sid, 'ct:311'] }, { rule: 'prefer', type: 'node-affinity', resources: ['ct:311'], nodes: [{ node: 'node2', priority: 2 }, { node: 'node4', priority: 1 }], strict: true }]) {
    expect((await write(page, 'POST', '/cluster/ha/rules', { ...r, restart: true })).status()).toBe(200)
  }
}
const pickPower = async (page, id) => { await page.getByTestId('menu-power').click(); await page.getByTestId(`power-${id}`).click() }

for (const [kind, sid, call] of [['container', 'ct:313', 'POST /cts/node1/313/power'], ['VM', 'vm:224', 'POST /vms/node1/224/power']]) {
  test(`power: a start of a ${kind} that makes HA move a container is asked about in a dialog, and only its button accepts`, async ({ page }) => {
    await startMoves(page, sid)
    await page.goto(`/guests/${sid.slice(3)}`)
    const sent = changes(page)
    await page.getByTestId('power-main').click()
    await expect(page.getByTestId('ha-restart-note')).toHaveCount(0) // nothing is said before the API asks
    await expect(page.getByTestId('inline-confirm')).not.toContainText('restart')
    await page.getByTestId('inline-confirm-submit').click()
    await expect(page.getByTestId('power-restart')).toBeVisible()
    await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
    // Cancel: nothing was changed, and the next start asks again
    await page.getByTestId('confirm-cancel').click()
    await expect(page.getByTestId('power-restart')).toHaveCount(0)
    await page.getByTestId('power-main').click()
    await page.getByTestId('inline-confirm-submit').click()
    await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
    expect(sent).toEqual([{ call, body: { action: 'start' } }, { call, body: { action: 'start' } }])
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByTestId('power-restart')).toHaveCount(0)
    await expect(page.getByTestId('toast').filter({ hasText: 'Started: Start' })).toHaveCount(1)
    expect(sent.slice(2)).toEqual([{ call, body: { action: 'start', restart: true } }])
  })
}

test('power: a shutdown asks in the same way', async ({ page }) => {
  await stopMoves(page, 'vm:218')
  await page.goto('/guests/218')
  const sent = changes(page)
  await page.getByTestId('power-main').click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('power-restart')).toHaveCount(0)
  expect(sent.map((x) => x.body)).toEqual([{ action: 'shutdown' }, { action: 'shutdown', restart: true }])
})

test('power: a stop asks in its own dialog, with the name typed; a yes is for this stop only', async ({ page }) => {
  await stopMoves(page, 'vm:218')
  await page.goto('/guests/218')
  const sent = changes(page)
  const ask = async () => {
    await pickPower(page, 'stop')
    await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
    await page.getByTestId('confirm-input').fill(await page.getByRole('heading', { level: 1 }).textContent())
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
    await expect(page.getByTestId('confirm-error')).toHaveText('assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.')
  }
  await ask()
  await page.getByTestId('confirm-cancel').click()
  await ask()
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('power-confirm')).toHaveCount(0)
  const confirm = expect.any(String)
  expect(sent.map((x) => x.body)).toEqual([{ action: 'stop', confirm }, { action: 'stop', confirm }, { action: 'stop', confirm, restart: true }])
})

const STUCK = 'assets1: Snapshot x on local-lvm: Proxmox cannot move a container with snapshots on this storage. HA could not move it; delete the snapshots or let the HA rules keep it on node4'
for (const sid of ['ct:313', 'vm:224']) {
  test(`power, ${sid}: refused for a container that cannot move, in the API's words, once`, async ({ page }) => {
    await startMoves(page, sid)
    await mock(page, 'vmid=311&stuck=1')
    await page.goto(`/guests/${sid.slice(3)}`)
    await page.getByTestId('power-main').click()
    await page.getByTestId('inline-confirm-submit').click()
    await expect(page.getByTestId('inline-error')).toHaveText(STUCK)
    await expect(page.getByTestId('power-restart')).toHaveCount(0)
  })
}

test('power in bulk: the refused guest is in the toast with its reason and stays selected; the others start', async ({ page }) => {
  await startMoves(page)
  await page.request.get('/__mock/ha?vmid=224&state=stopped')
  await page.goto('/guests')
  await page.getByTestId('select-mode').click()
  for (const id of [313, 224]) await page.locator('tr', { has: page.locator(`a[href$="/guests/${id}"]`) }).getByTestId('select-guest').check()
  const sent = changes(page)
  const start = async () => { await page.locator('[data-bulk=start]').click(); await page.getByTestId('bulk-confirm').getByTestId('inline-confirm-submit').click() }
  await start()
  const toast = page.locator('[data-testid=toast][data-tone=error]')
  await expect(toast).toContainText('wiki1: This can make HA move assets1, and it restarts a running container when it moves it')
  await expect(toast).not.toContainText('Send restart')
  await expect(toast).not.toContainText('read again')
  await expect(page.getByTestId('bulk-count')).toHaveText('1 selected')
  await expect(page.getByTestId('power-restart')).toHaveCount(0)
  expect(sent.sort((a, b) => a.call.localeCompare(b.call))).toEqual([{ call: 'POST /cts/node1/313/power', body: { action: 'start' } }, { call: 'POST /vms/node1/224/power', body: { action: 'start' } }])
  await mock(page, 'vmid=311&stuck=1')
  await start()
  await expect(toast.filter({ hasText: STUCK })).toHaveCount(1)
  await expect(page.getByTestId('bulk-count')).toHaveText('1 selected')
})

test('power from the Held card: asked about in the same dialog', async ({ page }) => {
  await startMoves(page)
  await page.request.get('/__mock/held?ct=1')
  await page.goto('/c/acme-lab')
  const sent = changes(page)
  await page.getByTestId('held-row').filter({ hasText: 'wiki1' }).getByTestId('held-start').click()
  await page.getByTestId('held-confirm').getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('power-restart')).toHaveCount(0)
  expect(sent.map((x) => x.body)).toEqual([{ action: 'start' }, { action: 'start', restart: true }])
})

test('delete: taking the guest out of its rules can move a container: asked about, for exactly what is ticked', async ({ page }) => {
  await mock(page, 'vmid=313&node=node2')
  await write(page, 'POST', '/cluster/ha/resources', { sid: 'ct:313', state: 'started' })
  await stopMoves(page, 'ct:313')
  await page.goto('/guests/313?panel=delete')
  const sent = changes(page)
  await page.getByTestId('confirm-input').fill('wiki1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
  await page.getByTestId('delete-unreferenced').check()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(page.getByTestId('confirm-error')).toHaveCount(0)
  await page.getByTestId('delete-unreferenced').uncheck()
  await page.getByTestId('confirm-submit').click()
  await expect(page).toHaveURL(/\/guests$/)
  const body = { purge: true, destroy_unreferenced_disks: false, confirm: 'wiki1' }
  expect(sent).toEqual([body, { ...body, restart: true }].map((b) => ({ call: 'DELETE /cts/node2/313', body: b })))
})

test('Deploy into a rule that also places a container: refused with the plan, before anything is made', async ({ page }) => {
  expect((await write(page, 'POST', '/cluster/ha/rules', { rule: 'ct-nodes', type: 'node-affinity', resources: ['ct:311'], nodes: [{ node: 'node4' }], strict: false })).status()).toBe(200)
  await page.goto('/deploy?template=901')
  await page.getByTestId('dep-pattern').fill('lab-rule-{n}')
  await page.getByTestId('dep-ha').check()
  const sent = changes(page)
  await page.locator('#dep-ha-rule').selectOption('ct-nodes')
  await expect(page.getByText('This rule also places a container. Deploy without this rule, then add the VM to it on the HA page, which asks before the container restarts').first()).toBeVisible()
  await expect(page.getByTestId('deploy-submit')).toHaveAttribute('aria-disabled', 'true')
  await page.locator('#dep-ha-rule').selectOption('')
  await expect(page.getByTestId('deploy-submit')).not.toHaveAttribute('aria-disabled', 'true')
  expect(sent.every((x) => x.call.endsWith('/deploy/plan'))).toBe(true)
})
