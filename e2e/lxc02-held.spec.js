// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2, the fourth to sixth fix rounds: a guest page whose parts Proxmox did not
// answer while a task holds the container, the lock in the header, and a rollback with a start afterwards, which asks as Start does.
import { expect, test } from './helpers'

test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
test.beforeEach(({ page }) => page.request.get('/__mock/session?role=admin&task_ms=300'))
const mock = (page, q) => page.request.get(`/__mock/ct?${q}`)
const write = (page, method, path, data) => page.request.fetch(`/api/v1/clusters/acme-lab${path}`, { method, headers: { 'X-Overvisor-Intent': '1' }, data })
const changes = (page) => {
  const out = []
  page.on('request', (r) => { if (r.method() !== 'GET') out.push(r.postDataJSON()) })
  return out
}
const held = (what) => `Proxmox does not answer for this container's ${what} while a task holds it. They come back when the task ends.`
const STATE = "Its state here is the cluster list's."
const UNKNOWN = 'Proxmox did not answer in time for ci1. Nothing was sent: try again in a moment'
const LOCKED = 'ci1 is locked (rollback): wait for its task to end'

// ---- 3. parts that did not answer ----
test('snapshots that did not answer: said, no table, no count, no "No snapshots."; they come back by themselves', async ({ page }) => {
  await mock(page, 'vmid=312&held=snapshots,status')
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshots-unanswered')).toHaveText(held('snapshots'))
  for (const id of ['snapshot-list', 'snapshots-empty', 'snapshots-unreadable']) await expect(page.getByTestId(id)).toHaveCount(0)
  await expect(page.getByTestId('vm-snapshots').getByRole('heading')).toHaveText('Snapshots')
  await expect(page.locator('[data-tab="snapshots"]')).toHaveText('Snapshots')
  await page.getByTestId('menu-snapshots').click()
  await expect(page.getByTestId('snap-all')).toHaveText('All snapshots…')
  await page.keyboard.press('Escape')
  // a task of someone else: nothing tells this page that it ended
  await mock(page, 'vmid=312&held=0')
  await expect(page.getByTestId('snapshot-list')).toContainText('clean', { timeout: 15_000 })
  await expect(page.getByTestId('snapshots-unanswered')).toHaveCount(0)
})

test('no snapshots is still "No snapshots."', async ({ page }) => {
  await mock(page, 'vmid=312&held=status&snapshots=0')
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshots-empty')).toBeVisible()
  await expect(page.getByTestId('snapshots-unanswered')).toHaveCount(0)
})

test('panels that need the snapshots say it too, and Clone is not offered without them', async ({ page }) => {
  await mock(page, 'vmid=312&held=snapshots')
  for (const panel of ['rollback', 'snapshot-delete']) {
    await page.goto(`/guests/312?panel=${panel}&snap=clean`)
    await expect(page.getByTestId('panel-unavailable')).toHaveText(held('snapshots'))
  }
  await page.goto('/guests/312?panel=clone')
  await expect(page.getByTestId('panel-unavailable')).toHaveText('Unavailable: Proxmox does not answer for its snapshots now.')
})

test('live values that did not answer: dashes and one line; what the cluster knows stays', async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await expect(page.getByTestId('live-unanswered')).toHaveCount(0)
  await mock(page, 'vmid=312&held=status')
  await page.goto('/guests/312')
  await expect(page.getByTestId('live-unanswered')).toHaveText(`${held('live values')} ${STATE}`)
  await expect(page.getByTestId('fact-uptime').locator('dd')).toHaveText('—')
  for (const id of ['fact-cpu-health', 'fact-mem-health']) {
    await expect(page.getByTestId(id).getByText('—', { exact: true })).toBeVisible()
    await expect(page.getByTestId(id)).not.toContainText('%')
  }
  await expect(page.getByTestId('fact-root-disk')).toContainText('— of 12.0 GiB')
  await expect(page.getByTestId('fact-root-disk').getByTestId('usage-bar')).toHaveCount(0)
  await expect(page.getByTestId('fact-swap').locator('dd')).toHaveText(/^— of /)
  await expect(page.getByTestId('fact-snapshots').locator('dd')).toHaveText('2')
  await expect(page.locator('main header').first()).toContainText('Running')
  await expect(page.locator('main')).not.toContainText('NaN')
  await mock(page, 'vmid=312&held=0')
  await expect(page.getByTestId('fact-uptime')).toContainText('since', { timeout: 15_000 })
  await expect(page.getByTestId('live-unanswered')).toHaveCount(0)
})

test("the configuration itself did not answer: the API's words, not \"Cluster unreachable\"; it comes back", async ({ page }) => {
  await mock(page, 'vmid=312&held=config')
  await page.goto('/guests/312')
  await expect(page.getByTestId('ct-unreadable')).toHaveText("The container's configuration could not be read: Proxmox does not answer for ci1 at the moment. A task may hold it: try again when the task has ended.")
  await expect(page.locator('body')).not.toContainText('Cluster unreachable')
  await mock(page, 'vmid=312&held=0')
  await expect(page.getByTestId('fact-os')).toContainText('Debian', { timeout: 15_000 })
  await expect(page.getByTestId('ct-unreadable')).toHaveCount(0)
})

test("state_unknown is shown in the API's words: power, a move, a snapshot, a rollback", async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await mock(page, 'vmid=312&held=status,snapshots') // since the page was read
  await page.getByTestId('power-main').click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('inline-confirm')).toContainText(UNKNOWN)
  await mock(page, 'vmid=312&held=0')
  for (const panel of ['snapshot-delete', 'rollback']) {
    await page.goto(`/guests/312?panel=${panel}&snap=clean`)
    await expect(page.getByTestId('confirm-submit')).toBeVisible()
    if (panel === 'rollback') await page.getByTestId('confirm-input').fill('ci1')
    await mock(page, 'vmid=312&held=status,snapshots')
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByTestId('confirm-error')).toHaveText(UNKNOWN)
    await mock(page, 'vmid=312&held=0')
  }
  await mock(page, 'vmid=312&lock=rollback')
  await page.goto('/guests/312?do=migrate&target=node2')
  await expect(page.getByRole('dialog')).toContainText(LOCKED)
})

// ---- the fifth round, points 4 to 7: the four findings of the fourth look ----
const guestReads = (page, vmid) => {
  const at = []
  page.on('request', (r) => { if (new RegExp(`/vms/node\\d/${vmid}$`).test(r.url())) at.push(Date.now()) })
  return at
}

test('a page that was read before the task took hold: its old live values do not stay as if they were current', async ({ page }) => {
  await page.clock.install()
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await mock(page, 'vmid=312&held=status,snapshots')
  // /live, read every 30 s, leaves the container out from now on: that is how the page can know
  await page.clock.runFor(31_000)
  await page.waitForTimeout(500) // its answer, in real time
  await page.clock.runFor(10_500)
  await expect(page.getByTestId('live-unanswered')).toBeVisible({ timeout: 50_000 })
  await expect(page.getByTestId('fact-uptime').locator('dd')).toHaveText('—')
})

test('a refresh that Proxmox did not answer after a complete answer: the page is read again', async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await expect(page.getByTestId('fact-snapshots').locator('dd')).toHaveText('2')
  await mock(page, 'vmid=312&held=config')
  // the page is refreshed when its own write is accepted and when that task ends, and by nothing else here
  const refused = []
  page.on('response', (r) => { if (/\/vms\/node1\/312$/.test(r.url())) refused.push(r.status()) })
  await page.getByTestId('menu-snapshots').click()
  await page.getByTestId('snap-take').click()
  await page.getByTestId('side-panel').getByRole('textbox').first().fill('later')
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByText(/later.*: OK/).first()).toBeVisible()
  await expect.poll(() => refused.length).toBeGreaterThan(1)
  await page.waitForTimeout(500)
  expect(new Set(refused)).toEqual(new Set([504]))
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await mock(page, 'vmid=312&held=0')
  await expect(page.getByTestId('fact-snapshots').locator('dd')).toHaveText('3', { timeout: 15_000 })
})

test('a page whose answer is complete is not read again by itself', async ({ page }) => {
  await page.clock.install()
  const reads = guestReads(page, 312)
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  const before = reads.length
  for (let i = 0; i < 4; i++) { await page.clock.runFor(11_000); await page.waitForTimeout(200) }
  expect(reads.length).toBe(before)
})

test('a stopped container that a task holds has no live values that come back', async ({ page }) => {
  await mock(page, 'vmid=313&held=status')
  await page.goto('/guests/313')
  await expect(page.getByTestId('vm-header')).toContainText('Stopped')
  await expect(page.getByTestId('live-unanswered')).toHaveCount(0)
})

test('answers slower than the time between two reads: each is waited for and shown, never two at once', async ({ page }) => {
  test.setTimeout(60_000)
  await mock(page, 'vmid=312&held=status')
  let [open, most, n] = [0, 0, 0]
  await page.route(/\/vms\/node1\/312$/, async (r) => {
    n += 1
    most = Math.max(most, ++open)
    const res = await r.fetch()
    if (n > 1) await new Promise((go) => setTimeout(go, 12_000))
    open -= 1
    await r.fulfill({ response: res }).catch(() => {})
  })
  await page.goto('/guests/312')
  await expect(page.getByTestId('live-unanswered')).toBeVisible()
  await mock(page, 'vmid=312&held=0')
  await expect(page.getByTestId('fact-uptime')).toContainText('since', { timeout: 30_000 })
  expect(most).toBe(1)
})

// ---- the fifth round, point 8: the task by name ----
const byTask = (what, name) => new RegExp(`^${name} has been running since \\d\\d:\\d\\d: Proxmox does not answer for this container's ${what} while this task holds it\\. They come back when the task ends\\.`)
const BY_ROLLBACK = 'ci1 is held by a running task (Rollback): wait for it to end'

test('the task that holds the container is named, with its start, in the line, on the tab and in the panels; without held_by nothing is named', async ({ page }) => {
  await mock(page, 'vmid=312&held=status,snapshots&task=vzrollback')
  const { data } = await (await write(page, 'GET', '/vms/node1/312')).json()
  expect(data.unanswered).toEqual(['snapshots', 'status'])
  expect(data.held_by).toMatchObject({ type: 'vzrollback', user: expect.any(String), starttime: expect.any(Number) })
  const since = new Date(data.held_by.starttime * 1000).toLocaleTimeString('en-GB', { timeZone: (await (await page.request.get('/api/v1/site')).json()).timezone ?? 'UTC', hour: '2-digit', minute: '2-digit' })
  await page.goto('/guests/312')
  await expect(page.getByTestId('live-unanswered')).toHaveText(byTask('live values', 'Rollback'))
  await expect(page.getByTestId('live-unanswered')).toContainText(`since ${since}: `)
  await expect(page.getByTestId('live-unanswered')).toContainText(STATE)
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshots-unanswered')).toHaveText(byTask('snapshots', 'Rollback'))
  await page.goto('/guests/312?panel=rollback&snap=clean')
  await expect(page.getByTestId('panel-unavailable')).toHaveText(byTask('snapshots', 'Rollback'))
  await mock(page, 'vmid=312&held=status&task=vzdump')
  await page.goto('/guests/312')
  await expect(page.getByTestId('live-unanswered')).toHaveText(byTask('live values', 'Backup'))
  await mock(page, 'vmid=312&held=0')
  await mock(page, 'vmid=312&held=status')
  await page.goto('/guests/312')
  await expect(page.getByTestId('live-unanswered')).toHaveText(`${held('live values')} ${STATE}`)
})

test("state_unknown names the task, in the API's words", async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await mock(page, 'vmid=312&held=status&task=vzrollback')
  await page.getByTestId('power-main').click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('inline-confirm')).toContainText(BY_ROLLBACK)
})

test('a running container rolled back here: its state is not asked for, and the page says by which task it is held', async ({ page }) => {
  await page.request.get('/__mock/session?role=admin&task_ms=4000')
  await page.goto('/guests/312?panel=rollback&snap=clean')
  await page.getByTestId('confirm-input').fill('ci1')
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('live-unanswered')).toHaveText(byTask('live values', 'Rollback'))
  await expect(page.getByTestId('fact-uptime').locator('dd')).toHaveText('—')
  // the task ends first; the API asks for the state again 10 s after it sent the rollback at the earliest
  await expect(page.getByTestId('live-unanswered')).toHaveText(`${held('live values')} ${STATE}`, { timeout: 10_000 })
  await expect(page.getByTestId('fact-uptime')).toContainText('since', { timeout: 25_000 })
  await expect(page.getByTestId('live-unanswered')).toHaveCount(0)
})

for (const [how, q, why] of [
  ['held by a known task', 'held=status&task=vzrollback', 'assets1 is held by a running task (Rollback): wait for it to end'],
  ['silent', 'held=status', 'Proxmox did not answer in time for assets1. Nothing was sent: try again in a moment'],
  ['locked', 'lock=rollback', 'assets1 is locked (rollback): wait for its task to end'],
]) {
  test(`a move that takes a container along that is ${how}: the check says why it cannot go`, async ({ page }) => {
    for (const id of [311, 312]) await mock(page, `vmid=${id}&disks=san-vm&snapshots=0`)
    await write(page, 'POST', '/cluster/ha/resources', { sid: 'ct:312' })
    expect((await write(page, 'POST', '/cluster/ha/rules', { rule: 'pair', type: 'resource-affinity', affinity: 'positive', resources: ['ct:311', 'ct:312'], restart: true })).status()).toBe(200)
    await mock(page, `vmid=311&${q}`)
    const res = await write(page, 'GET', '/cts/node1/312/migrate?target=node2')
    expect(res.status()).toBe(200)
    const { data } = await res.json()
    expect(data.along).toEqual([{ sid: 'ct:311', name: 'assets1', running: true }])
    expect(data.blockers).toEqual([why])
    const no = await write(page, 'POST', '/cts/node1/312/migrate', { target: 'node2', restart: true })
    expect([no.status(), (await no.json()).error]).toEqual([409, 'migrate_blocked'])
    await page.goto('/guests/312?do=migrate&target=node2')
    await expect(page.getByRole('dialog')).toContainText(why)
    await expect(page.getByTestId('migrate-submit')).toHaveCount(0) // a blocked move has no button to try
  })
}

// ---- the sixth round: the two findings of the fifth look ----
test('a container that the list calls stopped while a task holds it: the page still names the task', async ({ page }) => {
  await mock(page, 'vmid=313&held=status&task=vzstart')
  await page.goto('/guests/313')
  await expect(page.getByTestId('vm-header')).toContainText('Stopped')
  await expect(page.locator('main')).toContainText(/Start has been running since \d\d:\d\d/)
  await expect(page.locator('main')).toContainText("Its state here is the cluster list's.")
})

test('when the hold ends, the address comes back with the live values', async ({ page }) => {
  await page.clock.install()
  await mock(page, 'vmid=312&held=status&task=vzrollback')
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-ip')).toContainText('Proxmox did not answer in time')
  await mock(page, 'vmid=312&held=0')
  await page.clock.runFor(10_500)
  await expect(page.getByTestId('live-unanswered')).toHaveCount(0)
  await expect(page.getByTestId('fact-ip')).not.toContainText('Proxmox did not answer in time')
})

// ---- 4. the lock ----
test("the lock is in the header of a container's page, and goes with the task", async ({ page }) => {
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-uptime')).toContainText('since')
  await expect(page.getByTestId('vm-lock')).toHaveCount(0)
  await mock(page, 'vmid=312&lock=rollback')
  await page.goto('/guests/312')
  await expect(page.getByTestId('vm-header').getByTestId('vm-lock')).toHaveText('rollback')
  await mock(page, 'vmid=312&lock=0')
  await expect(page.getByTestId('vm-lock')).toHaveCount(0, { timeout: 15_000 })
})

test("the lock is in the header of a VM's page, drawn as in the node's guest list, and goes with the task", async ({ page }) => {
  let lock = 'backup'
  await page.route(/\/vms\/node2\/218$/, async (r) => {
    const res = await r.fetch()
    const j = await res.json()
    if (lock) j.data.config.lock = lock
    return r.fulfill({ response: res, json: j })
  })
  await page.goto('/guests/218')
  await expect(page.getByTestId('vm-header').getByTestId('vm-lock')).toHaveText('backup')
  const own = await page.getByTestId('vm-lock').getAttribute('class')
  lock = null
  await expect(page.getByTestId('vm-lock')).toHaveCount(0, { timeout: 15_000 })
  // drawn as there
  await page.route(/\/nodes\/node2\/maintenance$/, async (r) => {
    const res = await r.fetch()
    const j = await res.json()
    j.data.guests.find((g) => g.vmid === 218).lock = 'backup'
    return r.fulfill({ response: res, json: j })
  })
  await page.goto('/nodes/node2')
  expect(await page.locator('tr[data-vmid="218"] [data-cell="status"]').getByText('backup', { exact: true }).getAttribute('class')).toBe(own)
})

// ---- 5. a rollback with a start afterwards ----
const MAY = 'HA restarts a running container when it moves it. This may restart assets1 (CT 311).'
const AGAIN = 'assets1 (CT 311) may restart. Nothing was changed yet: do it again to accept that.'
const follow = async (page, sid) => expect((await write(page, 'POST', '/cluster/ha/rules', { rule: 'follow', type: 'resource-affinity', affinity: 'positive', resources: [sid, 'ct:311'] })).status()).toBe(200)

test('rollback of a VM with a start afterwards: asked about in the form, accepted by its button; without the start nothing is asked', async ({ page }) => {
  await page.request.get('/__mock/ha?vmid=224&state=stopped')
  await write(page, 'POST', '/vms/node1/224/snapshots', { name: 'first' })
  await expect.poll(async () => (await (await write(page, 'GET', '/vms/node1/224')).json()).data.snapshots.filter((s) => s.name === 'first').length).toBe(1)
  await follow(page, 'vm:224')
  await page.goto('/guests/224?panel=rollback&snap=first')
  const name = await page.getByRole('heading', { level: 1 }).textContent()
  const sent = changes(page)
  const start = page.getByRole('checkbox', { name: 'Start the VM after the rollback' })
  await start.check()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0) // nothing is said before the API asks
  await page.getByTestId('confirm-input').fill(name)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
  await expect(page.getByTestId('confirm-error')).toHaveText(AGAIN)
  // the question is about the start: without it, it goes, and with it, it is back
  await start.uncheck()
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
  await expect(page.getByTestId('confirm-error')).toHaveCount(0)
  await start.check()
  await expect(page.getByTestId('ha-restart-note')).toHaveText(MAY)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByText(`Roll back ${name} to first: OK`).first()).toBeVisible()
  expect(sent).toEqual([{ confirm: name, start: true }, { confirm: name, start: true, restart: true }])
  await page.goto('/guests/224?panel=rollback&snap=first')
  await page.getByTestId('confirm-input').fill(name)
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('rollback-dialog')).toHaveCount(0)
  expect(sent.slice(2)).toEqual([{ confirm: name }])
})

test("rollback of a VM with a start afterwards: refused for a container that cannot move, in the API's words", async ({ page }) => {
  await page.request.get('/__mock/ha?vmid=224&state=stopped')
  await write(page, 'POST', '/vms/node1/224/snapshots', { name: 'first' })
  await expect.poll(async () => (await (await write(page, 'GET', '/vms/node1/224')).json()).data.snapshots.filter((s) => s.name === 'first').length).toBe(1)
  await follow(page, 'vm:224')
  await mock(page, 'vmid=311&stuck=1')
  await page.goto('/guests/224?panel=rollback&snap=first')
  await page.getByRole('checkbox', { name: 'Start the VM after the rollback' }).check()
  await page.getByTestId('confirm-input').fill(await page.getByRole('heading', { level: 1 }).textContent())
  await page.getByTestId('confirm-submit').click()
  await expect(page.getByTestId('confirm-error')).toHaveText('assets1: Snapshot x on local-lvm: Proxmox cannot move a container with snapshots on this storage. HA could not move it; delete the snapshots or let the HA rules keep it on node4')
  await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
})

/** wiki1 (CT 313) runs while HA is asked to have it stopped, so its start after the rollback is a change for HA. */
const runsUnasked = async (page, rule) => {
  await write(page, 'POST', '/cts/node1/313/snapshots', { name: 'first' })
  await expect.poll(async () => (await (await write(page, 'GET', '/vms/node1/313')).json()).data.snapshots.length).toBe(2)
  await mock(page, 'vmid=313&disks=san-vm')
  expect((await write(page, 'POST', '/cluster/ha/resources', { sid: 'ct:313', state: 'stopped' })).status()).toBe(200)
  expect((await write(page, 'POST', '/cluster/ha/rules', rule)).status()).toBe(200)
  await mock(page, 'vmid=313&start=1')
}
for (const [what, rule, who] of [
  ['another', { rule: 'follow', type: 'resource-affinity', affinity: 'positive', resources: ['ct:313', 'ct:311'] }, 'wiki1 (CT 313), assets1 (CT 311)'],
  ['only itself', { rule: 'there', type: 'node-affinity', resources: ['ct:313'], nodes: [{ node: 'node2' }], strict: true }, 'wiki1 (CT 313)'],
]) {
  test(`rollback of a running container that lets HA move ${what}: named and asked about, never accepted unseen`, async ({ page }) => {
    await runsUnasked(page, rule)
    await page.goto('/guests/313?panel=rollback&snap=first')
    await expect(page.getByTestId('ct-rollback-text')).toBeVisible()
    await expect(page.getByTestId('ha-restart-note')).toHaveCount(0)
    const sent = changes(page)
    await page.getByTestId('confirm-input').fill('wiki1')
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByTestId('ha-restart-note')).toHaveText(`HA restarts a running container when it moves it. This may restart ${who}.`)
    await expect(page.getByTestId('confirm-error')).toHaveText(`${who} may restart. Nothing was changed yet: do it again to accept that.`)
    expect(sent).toEqual([{ confirm: 'wiki1' }])
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByText('Roll back wiki1 to first: OK').first()).toBeVisible()
    expect(sent.slice(1)).toEqual([{ confirm: 'wiki1', restart: true }])
  })
}
