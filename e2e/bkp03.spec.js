// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-03: the Backups page with the copies on the backup servers. Every state is the contract's example file or what
// the route answers on the API tests' mock backup server (e2e/bkp03-data.mjs); SCREENSHOTS=1 also writes one picture of each state per theme.
import AxeBuilder from '@axe-core/playwright'
import { AT, answer, backupsOf, copies, only } from './bkp03-data.mjs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const env = (data) => ({ json: { data, fetched_at: AT, stale: false } })
const FAIL = { status: 503, json: { error: 'cluster_unreachable' } }
/** Open the page on these two answers; `c` may also be a whole response, or a function of the route. */
async function open(page, d, c) {
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(d)))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => (typeof c === 'function' ? c(r) : r.fulfill(c.configured === undefined ? c : env(c))))
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-page')).toBeVisible()
  await expect(page.getByTestId('copies-loading')).toHaveCount(0)
}
const guest = (page, vmid) => page.locator(`[data-testid=backups-guest][data-vmid="${vmid}"]`)
const line = (page, vmid, place) => guest(page, vmid).locator(`[data-testid=copy-line][data-location="pbs-a/${place}"]`)
const chips = (loc) => loc.locator('[data-tone]').evaluateAll((els) => els.map((e) => `${e.textContent}/${e.dataset.tone}`))
const runs = (page) => page.getByTestId('last-run-item').allTextContents()
const order = (page) => page.getByTestId('backups-guest').evaluateAll((els) => els.map((e) => Number(e.dataset.vmid)))

const noOps = () => { const d = backupsOf(); return { ...d, known: false, why: 'Backups are listed with the ops token, which this cluster does not have', guests: d.guests.map((g) => ({ ...g, last: null, count: 0, late: false })) } }

const STATES = {
  healthy: [() => only(backupsOf(), 205), () => only(copies(), 205)],
  'copy-states': [() => backupsOf(), () => copies()],
  syncing: [() => backupsOf(), () => answer('syncing')],
  'sync-failed': [() => backupsOf(), () => answer('sync_failed')],
  'sync-warnings': [() => backupsOf(), () => answer('sync_warnings')],
  'copy-forbidden': [() => backupsOf(), () => answer('copy_forbidden')],
  'push-elsewhere': [() => backupsOf(), () => answer('push_elsewhere')],
  'push-failed': [() => backupsOf(), () => answer('push_failed')],
  'copy-shared': [() => backupsOf(), () => answer('copy_shared')],
  'second-server': [() => backupsOf(), () => answer('push_to_second')],
  'not-connected': [() => backupsOf(), () => answer('not_configured')],
  'copies-failed': [() => backupsOf(), () => FAIL],
  'server-unknown': [() => backupsOf(), () => answer('down')],
  'no-ops-token': [noOps, () => copies()],
  'no-guests': [() => ({ ...backupsOf(), guests: [] }), () => ({ ...copies(), guests: [] })],
}
const at = (page, state) => open(page, STATES[state][0](), STATES[state][1]())

test('the contract example, unchanged: all healthy', async ({ page }) => {
  await at(page, 'healthy')
  await expect(page.getByTestId('sum-fresh')).toHaveText('1of 1 backed up')
  await expect(page.getByTestId('sum-verified')).toHaveText('1of 1 verified')
  const offsite = page.getByTestId('cell-copy-pbs-a/copy-s3')
  await expect(offsite).toHaveText('Offsite1of 1 synced0of 1 copies verified')
  for (const id of ['sum-late', 'sum-never', 'sum-uncovered', 'sum-failed', 'copies-off', 'copies-failed']) await expect(page.getByTestId(id)).toHaveCount(0)
  expect(await runs(page)).toEqual(['BackupOK17 Nov 19:10', 'VerifyOK18 Nov 02:10', 'Prune copy-pruneWarnings18 Nov 06:12The job ended with 1 warning', 'Sync vault → OffsiteOK18 Nov 04:00', 'Garbage collectionOK18 Nov 05:10'])
  await expect(page.getByTestId('next-sync')).toHaveText('Next sync19 Nov 02:30')
  await expect(guest(page, 205).getByRole('cell')).toHaveText([
    '2026-11-17 19:00 UTC', '15 h 20 m', 'vaultVerified', '7 · since 11 Nov', 'Every night', 'OffsiteSyncedNot verified', '7 · since 11 Nov',
  ])
  await page.getByTestId('problems-only').click()
  await expect(page.getByTestId('guests-none')).toHaveText('No guest has a problem.')
})

test('one of each copy state: colour only for a state, the reason on the page, problems first', async ({ page }) => {
  await at(page, 'copy-states')
  await expect(page.getByTestId('cell-copy-pbs-a/copy-s3')).toHaveText('Offsite1of 5 synced1waiting1behind1missing1excluded0of 3 copies verified')
  expect(await order(page)).toEqual([240, 220, 210, 205, 230, 215])
  expect(await chips(line(page, 205, 'copy-s3'))).toEqual(['Synced/good', 'Not verified/none'])
  expect(await chips(line(page, 210, 'copy-s3'))).toEqual(['Behind 1/warn', 'Not verified/none'])
  expect(await chips(line(page, 215, 'copy-s3'))).toEqual(['Waiting/none', 'Not verified/none'])
  await expect(line(page, 215, 'copy-s3')).toContainText('next sync 19 Nov 02:30')
  expect(await chips(line(page, 220, 'copy-s3'))).toEqual(['Missing/bad'])
  await expect(line(page, 220, 'copy-s3').getByTestId('copy-why')).toHaveText('No backup of this guest is in the copy, though a sync has run since its first backup')
  expect(await chips(line(page, 220, 'vault'))).toEqual(['Verify failed/bad', 'Not encrypted/none'])
  expect(await chips(line(page, 230, 'copy-s3'))).toEqual(['Excluded/none'])
  await expect(line(page, 230, 'copy-s3').getByTestId('copy-why')).toHaveText("The sync job's group filter leaves this guest out")
  // each line's restore points are beside it
  const top = (l) => l.evaluate((el) => [el.getBoundingClientRect().top, el.nextElementSibling.getBoundingClientRect().top])
  for (const place of ['vault', 'copy-s3']) { const [a, b] = await top(line(page, 210, place)); expect(a).toBe(b) }
})

test('a sync that is running', async ({ page }) => {
  await at(page, 'syncing')
  // what is in the copy already is there, whatever the job does
  expect((await chips(line(page, 205, 'copy-s3')))[0]).toBe('Synced/good')
  for (const vmid of [210, 215, 220]) expect((await chips(line(page, vmid, 'copy-s3')))[0]).toBe('Syncing/none')
  await expect(page.getByTestId('copy-synced')).toHaveText('1of 5 synced')
  await expect(page.getByTestId('copy-syncing')).toHaveText('3syncing')
  await expect(page.locator('[data-testid=last-run-item][data-kind=Sync]')).toHaveText('Sync vault → OffsiteRunningsince 18 Nov 10:10')
})

test('a state that is not in the contract is unknown', async ({ page }) => {
  await open(page, backupsOf(), copies((c) => { c.guests.find((g) => g.vmid === 215).copies[1].state = 'perfect' }))
  expect((await chips(line(page, 215, 'copy-s3')))[0]).toBe('Unknown/none')
  await expect(page.getByTestId('copy-unknown')).toHaveText('1unknown')
})

test('a job that failed, ended with warnings or is not understood says why beside its chip', async ({ page }) => {
  const sync = page.locator('[data-testid=last-run-item][data-kind=Sync]')
  const job = page.locator('[data-testid=datastore][data-store=copy-s3]').getByTestId('pbs-job').last()
  await at(page, 'sync-failed')
  await expect(sync).toHaveText('Sync vault → OffsiteFailed18 Nov 04:00The job ended with an error: its task log on the backup server says which')
  expect(await chips(sync)).toEqual(['Failed/bad'])
  await expect(job).toContainText('Failed18 Nov 04:00The job ended with an error: its task log on the backup server says which')
  await at(page, 'sync-warnings')
  await expect(sync).toHaveText('Sync vault → OffsiteWarnings18 Nov 04:00The job ended with 3 warnings')
  expect(await chips(sync)).toEqual(['Warnings/warn'])
  await expect(job).toContainText('Warnings18 Nov 04:00The job ended with 3 warnings')
  await open(page, backupsOf(), answer('failed_jobs'))
  expect((await runs(page)).slice(1, 4)).toEqual([
    'Verify verify-vaultFailed18 Nov 02:10The job ended with an error: its task log on the backup server says which',
    'Prune copy-pruneWarnings18 Nov 06:12The job ended with 1 warning', 'Prune prune-vaultUnknownThe backup server does not know how the last run ended',
  ])
})

test('no backup server connected: one muted chip, and today\'s facts in the row', async ({ page }) => {
  await at(page, 'not-connected')
  await expect(page.getByTestId('copies-off')).toHaveText('Backup server: not connected')
  await expect(page.getByTestId('copies-off')).toHaveAttribute('data-tone', 'none')
  for (const id of ['last-run', 'backup-servers', 'copies-failed']) await expect(page.getByTestId(id)).toHaveCount(0)
  await expect(guest(page, 205).getByRole('cell')).toHaveText(['2026-11-17 19:00 UTC', '15 h 20 m', 'vault on 10.20.0.44VerifiedEncrypted', '7', 'Every night'])
})

test('the second answer fails: the page works, the copies are unknown, the live label stays', async ({ page }) => {
  await at(page, 'copies-failed')
  await expect(page.getByTestId('copies-failed')).toHaveText('The copies are unknown: Cluster unreachable.')
  await expect(page.getByTestId('copies-off')).toHaveCount(0)
  await expect(page.getByTestId('backup-servers')).toHaveCount(0)
  expect(await runs(page)).toEqual(['BackupOK17 Nov 19:10', 'VerifyUnknown', 'PruneUnknown', 'SyncUnknown', 'Garbage collectionUnknown'])
  expect(await chips(guest(page, 205))).toEqual(['Verified/good', 'Encrypted/none'])
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
})

test('an answer that does not say whether a server is connected is not "not connected"', async ({ page }) => {
  await open(page, backupsOf(), env({}))
  await expect(page.getByTestId('copies-failed')).toContainText('The copies are unknown')
  await expect(page.getByTestId('copies-off')).toHaveCount(0)
})

test('the second answer is slow: the page is there before it, and says so', async ({ page }) => {
  let go
  const held = new Promise((r) => { go = r })
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(backupsOf())))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), async (r) => { await held; await r.fulfill(env(copies())) })
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('copies-loading')).toHaveText('Reading the backup servers…')
  await expect(guest(page, 205)).toContainText('vault on 10.20.0.44')
  expect(await runs(page)).toEqual(['BackupOK17 Nov 19:10'])
  go()
  await expect(line(page, 205, 'copy-s3')).toContainText('Synced')
  await expect(page.getByTestId('copies-loading')).toHaveCount(0)
})

for (const [name, why] of [['down', 'The backup server does not answer'], ['refused', 'The backup server refused the token']]) {
  test(`a server that could not be read (${name}): the copies are unknown with the reason, never synced, and a problem`, async ({ page }) => {
    await open(page, backupsOf(), answer(name))
    await expect(page.getByTestId('server-unread')).toHaveText(`Backup server AUnknown ${why}`)
    await expect(page.getByTestId('copies-errors')).toHaveText(`vault: ${why}.`)
    await expect(page.getByTestId('cell-unread-pbs-a:')).toHaveText('Backup server A5copies unknown')
    await expect(page.getByTestId('copy-synced')).toHaveCount(0)
    await expect(page.locator('[data-testid=last-run-item][data-kind=Verify]')).toHaveText('VerifyUnknown')
    // the facts of Proxmox's own list are still there
    await expect(guest(page, 205).getByRole('cell')).toHaveText(['2026-11-17 19:00 UTC', '15 h 20 m', 'vaultVerifiedEncrypted', '7 on all storages', 'Every night', `Backup server ACopies unknown${why}`, 'Unknown'])
    await expect(page.getByTestId('copy-verified')).toHaveCount(0)
    await expect(page.getByTestId('backups-guests').locator('[data-tone=good]')).toHaveText(['Verified', 'Verified', 'Verified'])
    await page.getByTestId('problems-only').click()
    expect(await order(page)).toEqual([240, 220, 205, 210, 230, 215])
  })
}

test('a copy that the token may not read is there, unknown with the reason', async ({ page }) => {
  await at(page, 'copy-forbidden')
  await expect(line(page, 205, 'copy-s3')).toHaveText('copy-s3UnknownThe token has no right to read this')
  await expect(page.getByTestId('cell-copy-pbs-a/copy-s3')).toHaveText('copy-s30of 5 synced5unknown')
  await expect(page.getByTestId('copies-errors')).toHaveText('pbs-a/copy-s3: The token has no right to read this.')
  await page.getByTestId('problems-only').click()
  expect(await order(page)).toEqual([240, 220, 205, 210, 230, 215])
})

test('a push names the server it goes to; what is there is not checked, and no problem, when that server is not set up here', async ({ page }) => {
  const sync = page.locator('[data-testid=last-run-item][data-kind=Sync]')
  await at(page, 'push-elsewhere')
  await expect(sync).toHaveText('Sync vault → site-b: vaultOK18 Nov 04:00')
  await expect(guest(page, 205).getByTestId('copy-line').last()).toHaveText('site-b: vaultNot checkedsite-b is not set up here')
  expect(await chips(guest(page, 205).getByTestId('copy-line').last())).toEqual(['Not checked/none'])
  await expect(page.getByTestId('cell-copy-site-b:/vault')).toHaveText('site-b: vault5not checked')
  await expect(page.getByTestId('copies-errors')).toHaveCount(0)
  await at(page, 'second-server')
  await expect(sync).toHaveText('Sync vault → Backup server B: vaultOK18 Nov 04:00')
  await expect(guest(page, 205).getByTestId('copy-line')).toHaveText([/^vault \(Backup server A\)Verified/, /^vault \(Backup server B\)Synced/])
  await expect(page.locator('[data-testid=datastore]').last()).toContainText('vault → Backup server B: vault')
})

test('a push to a server that is not set up here: no problem while the job runs well, a problem with the reason when it failed', async ({ page }) => {
  const d = only(backupsOf(), 205)
  await open(page, d, only(answer('push_elsewhere'), 205))
  await page.getByTestId('problems-only').click()
  await expect(page.getByTestId('guests-none')).toHaveText('No guest has a problem.')
  await open(page, d, only(answer('push_failed'), 205))
  await page.getByTestId('problems-only').click()
  await expect(guest(page, 205).getByTestId('copy-line').last()).toHaveText('site-b: vaultUnknownSync job to-site-b: The job ended with an error: its task log on the backup server says which')
  await expect(page.getByTestId('cell-copy-site-b:/vault')).toHaveText('site-b: vault0of 1 synced1unknown')
})

test('a copy that another cluster fills too: unknown with the reason, no figures of it', async ({ page }) => {
  await open(page, only(backupsOf(), 205), only(answer('copy_shared'), 205))
  await expect(guest(page, 205).getByRole('cell').nth(5)).toHaveText("OffsiteUnknownSync job other-to-s3 fills this copy from a place that is not this cluster's: these can be another guest's backups")
  await expect(guest(page, 205).getByRole('cell').nth(6)).toHaveText('Unknown')
  await expect(page.getByTestId('copy-verified')).toHaveCount(0)
})

test('a copy with two sources: each place has its line, and the job that failed its reason', async ({ page }) => {
  await open(page, only(backupsOf(), 205), only(answer('two_sources'), 205))
  await expect(guest(page, 205).getByTestId('copy-line')).toHaveText(['vaultVerified', 'vault2Verified', "OffsiteBehind 2Not verifiedvault2: The last sync failed and ended without this guest's newest backup"])
})

test('a second server that is down: its copies are unknown though the others are synced', async ({ page }) => {
  await open(page, only(backupsOf(), 205), only(answer('second_down'), 205))
  await expect(page.getByTestId('copy-synced')).toHaveText('1of 1 synced')
  await expect(page.getByTestId('cell-unread-pbs-b:')).toHaveText('Backup server B1copies unknown')
  await page.getByTestId('problems-only').click()
  await expect(guest(page, 205)).toContainText('Backup server BCopies unknownThe backup server does not answer')
})

test('a guest that Proxmox lists no backup of is not unknown while the server is down', async ({ page }) => {
  await at(page, 'server-unknown')
  await expect(guest(page, 240).getByTestId('copy-line')).toHaveText(['vaultNo backup'])
})

test('a primary place that could not be read says why, beside what Proxmox lists', async ({ page }) => {
  await open(page, only(backupsOf(), 205), only(answer('primary_unread_no_copy'), 205))
  await expect(line(page, 205, 'vault')).toHaveText('vaultVerifiedEncryptedThe backup server answered with an error (500)')
  await expect(page.getByTestId('cell-unread-pbs-a/vault')).toHaveText('vault1copies unknown')
})

test('no known problem is not the same as no problem: what is unknown is named', async ({ page }) => {
  const none = async () => { await page.getByTestId('problems-only').click(); return page.getByTestId('guests-none').innerText() }
  await open(page, only(backupsOf(), 205), FAIL)
  expect(await none()).toBe('No known problem. Unknown: the copies.')
  await expect(page.getByTestId('copies-unread')).toHaveText('Copies unknown')
  await open(page, only(noOps(), 205), answer('not_configured'))
  expect(await none()).toBe('No known problem. Unknown: the last backups.')
  await open(page, only(backupsOf(), 205), answer('not_configured'))
  expect(await none()).toBe('No guest has a problem.')
  // a failed refresh: the old answer stays, and is not proof of today
  await page.unrouteAll()
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(only(backupsOf(), 205))))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(env(only(copies(), 205))))
  await page.clock.install()
  await page.goto('/c/acme-lab/backups')
  expect(await none()).toBe('No guest has a problem.')
  await page.unrouteAll()
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(only(backupsOf(), 205))))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(env({ configured: true })))
  await page.clock.runFor(61_000)
  await expect(page.getByTestId('copies-failed')).toContainText('The last refresh of the copies failed (Unexpected answer from overvisor-api). They are shown as of 2026-11-18 10:20')
  await expect(page.getByTestId('guests-none')).toHaveText('No known problem. Unknown: what has changed since the last good answer.')
})

test('a datastore without garbage collection has no job; one the server is silent about is unknown', async ({ page }) => {
  await open(page, backupsOf(), answer('no_collection'))
  const gc = (store) => page.locator(`[data-testid=datastore][data-store="${store}"]`).getByRole('cell').nth(6)
  await expect(gc('vault')).toHaveText('No job')
  await expect(gc('copy-s3')).toContainText('UnknownThe backup server does not say anything about')
  await open(page, backupsOf(), answer('no_collection_elsewhere'))
  await expect(gc('spare')).toContainText('UnknownThe backup server does not say anything about')
})

test('no ops token, copies known: the last backups are unknown, the copies are shown', async ({ page }) => {
  await at(page, 'no-ops-token')
  await expect(page.getByTestId('backups-unknown')).toContainText('ops token')
  await expect(page.getByTestId('sum-fresh')).toHaveCount(0)
  await expect(page.getByTestId('sum-verified')).toHaveText('3of 5 verified')
  await expect(guest(page, 205)).toHaveAttribute('data-state', 'unknown')
  await expect(guest(page, 205).getByRole('cell').first()).toHaveText('Unknown')
  await expect(line(page, 205, 'copy-s3')).toContainText('Synced')
  await expect(guest(page, 240)).toContainText('Unknown')
})

test('a cluster with no guests', async ({ page }) => {
  await at(page, 'no-guests')
  await expect(page.getByTestId('guests-none')).toHaveText('This cluster has no guests.')
  await expect(page.getByTestId('copy-synced')).toHaveText('0of 0 synced')
  await expect(page.getByTestId('datastore')).toHaveCount(2)
})

test('the backup servers: disk of a bucket is its cache; jobs with state, end and next run', async ({ page }) => {
  await open(page, backupsOf(), copies((c) => { Object.assign(c.servers[0].datastores[0], { stored: null }); c.servers[0].datastores[0].verify[0].last.state = 'failed'; c.servers[0].syncs[0].next_run = AT - 1200 }))
  const row = (store) => page.locator(`[data-testid=datastore][data-store="${store}"]`)
  await expect(row('vault').getByRole('cell')).toHaveText([
    'vault', 'filesystem', '2.7 TiB of 10.9 TiB', 'Unknown', 'Failed18 Nov 02:10verify-vaultnext 19 Nov 01:30', 'OK18 Nov 03:18prune-vaultnext 19 Nov 03:15', 'OK18 Nov 05:10next 19 Nov 04:45', '—',
  ])
  await expect(row('copy-s3').getByRole('cell')).toHaveText([
    'Offsitecopy-s3', 's3', 'cache: 46.6 GiB of 186.3 GiB', '2.2 TiBas of 14 Nov 09:15', 'No job', 'Warnings18 Nov 06:12The job ended with 1 warningcopy-prunenext 19 Nov 06:10', 'OK14 Nov 09:15next 21 Nov 09:00',
    'vault → OffsiteOK18 Nov 04:00took 1 h 30 mvault-to-s3was due 18 Nov 10:00',
  ])
  await expect(page.locator('[data-testid=last-run-item][data-kind=Verify]')).toHaveText('Verify verify-vaultFailed18 Nov 02:10')
  await expect(page.getByTestId('next-sync')).toHaveText('Next sync was due18 Nov 10:00')
})

test('late says why when the API does; without a reason the hours are named, also in the row', async ({ page }) => {
  const d = backupsOf()
  const why = 'It was due at 2026-11-18 10:00 UTC and did not run'
  Object.assign(d.guests[0], { late: true, late_why: why, late_job: 'backup-d4976eeb-6649', due: AT - 1200 })
  await open(page, d, copies())
  await expect(guest(page, 205).getByTestId('late-why')).toHaveText(`Every night: ${why}`)
  await expect(page.getByTestId('sum-late')).toHaveText('1late')
  Object.assign(d.guests[0], { late_why: null, late_job: null, due: null })
  await open(page, d, copies())
  await expect(guest(page, 205).getByTestId('late-why')).toHaveText('No backup in 36 h')
  await expect(page.getByTestId('sum-late')).toHaveText('1late (none in 36 h)')
})

test('problems only and the filter, with the keyboard', async ({ page }) => {
  await at(page, 'copy-states')
  const sw = page.getByRole('switch', { name: 'Problems only' })
  await expect(sw).toHaveAttribute('aria-checked', 'false')
  await sw.focus()
  await page.keyboard.press('Space')
  await expect(sw).toHaveAttribute('aria-checked', 'true')
  expect(await order(page)).toEqual([240, 220, 210])
  await expect(page.getByTestId('guests-count')).toHaveText('3 of 6 shown')
  const box = page.getByRole('searchbox', { name: 'Filter guests by name or ID' })
  await box.fill('erp')
  expect(await order(page)).toEqual([210])
  await sw.click()
  await box.fill('230')
  expect(await order(page)).toEqual([230])
  await box.fill('zzz')
  await expect(page.getByTestId('guests-none')).toHaveText('No guest matches the filter.')
})

test("a job's short label leads to its row; the whole comment is only there", async ({ page }) => {
  await at(page, 'copy-states')
  await expect(page.getByTestId('backups-guests')).not.toContainText('since the move')
  const row = page.locator('[data-testid=backups-job]')
  await expect(row).toContainText('Every night (all guests; since the move to the new server)')
  await page.setViewportSize({ width: 1440, height: 500 })
  await guest(page, 205).getByRole('link', { name: 'Every night' }).click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/backups#job-backup-d4976eeb-6649$/)
  await expect(row).toBeInViewport()
  await expect(page.getByTestId('backups-page')).toBeVisible()
})

for (const theme of ['light', 'dark']) {
  test(`accessible; the tables scroll by themselves in a narrow window (${theme})`, async ({ page }) => {
    await setTheme(page, theme)
    const axe = async () => (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
    for (const state of ['copy-states', 'server-unknown', 'copy-forbidden', 'sync-failed', 'not-connected']) {
      await page.setViewportSize({ width: 1440, height: 1000 })
      await at(page, state)
      await page.getByTestId('problems-only').click()
      expect(await axe(), state).toEqual([])
    }
    await page.setViewportSize({ width: 390, height: 844 })
    await at(page, 'copy-states')
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0)
    for (const name of [/^Guests \(scrolls/, /^Backup servers \(scrolls/]) {
      const region = page.getByRole('region', { name })
      await region.focus()
      await page.keyboard.press('ArrowRight')
      await expect.poll(() => region.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0)
    }
    expect(await axe()).toEqual([])
  })
}

for (const theme of ['light', 'dark']) {
  test(`screenshots (${theme})`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'SCREENSHOTS=1 writes docs/screenshots')
    test.setTimeout(120_000)
    await setTheme(page, theme)
    for (const state of [...Object.keys(STATES), 'narrow']) {
      await page.setViewportSize(state === 'narrow' ? { width: 390, height: 844 } : { width: 1440, height: 900 })
      await at(page, state === 'narrow' ? 'copy-states' : state)
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `docs/screenshots/bkp03-${state}-${theme}.png`, fullPage: true })
    }
  })
}
