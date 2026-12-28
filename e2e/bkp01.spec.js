// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-01: the Backups page (the pve build on the mock API). Its states come from e2e/bkp01-data.mjs, put in place of the
// API's answer; the tests at the end use the mock's own answer (the generated fixtures).
import AxeBuilder from '@axe-core/playwright'
import { AT, backups, noJobsRead, noOpsToken } from './bkp01-data.mjs'
import { NOT_CONNECTED } from '../src/data/demoCopies.js'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const writes = async (page) => (await page.request.get('/__mock/writes')).json()
async function signIn(page, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
}
const isBackups = (u) => u.pathname.endsWith('/cluster/backups')
const isCopies = (u) => u.pathname.endsWith('/cluster/backup-copies')  // BKP-03: its states are in bkp03.spec.js
async function open(page, data, { role } = {}) {
  await signIn(page, role)
  await page.route(isBackups, (r) => r.fulfill({ json: { data, fetched_at: AT, stale: false } }))
  await page.route(isCopies, (r) => r.fulfill({ json: { data: NOT_CONNECTED, fetched_at: AT, stale: false } }))
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-page')).toBeVisible()
}
const guest = (page, vmid) => page.locator(`[data-testid=backups-guest][data-vmid="${vmid}"]`)
const job = (page, id) => page.locator(`[data-testid=backups-job][data-job="${id}"]`)

test('guests: problems first, with last backup, age, location, verified, encrypted, restore points and jobs', async ({ page }) => {
  await open(page, backups())
  await expect(page.getByTestId('sum-fresh')).toHaveText('3of 5 backed up')
  await expect(page.getByTestId('sum-late')).toHaveText('1late (none in 36 h)')
  await expect(page.getByTestId('sum-never')).toHaveText('1never backed up')
  await expect(page.getByTestId('sum-uncovered')).toHaveText('2not covered by a job')
  await expect(page.getByTestId('sum-verified')).toHaveText('2of 4 verified')
  await expect(page.getByTestId('sum-failed')).toHaveText('1failed')
  const order = await page.getByTestId('backups-guest').evaluateAll((els) => els.map((e) => `${e.dataset.vmid} ${e.dataset.state}`))
  expect(order).toEqual(['251 never', '210 late', '224 fresh', '214 fresh', '218 fresh', '901 template'])
  await expect(guest(page, 210).getByRole('cell')).toHaveText(['2026-10-02 00:16 UTC', '3 d 8 h 0 m, lateNo backup in 36 h', 'backup-aVerifiedEncrypted', '7', 'backup-nightly'])
  await expect(guest(page, 224)).toContainText('Verify failed')
  await expect(guest(page, 214).getByRole('cell')).toHaveText(['2026-10-04 12:16 UTC', '20 h 0 m', 'backup-aNot verifiedNot encrypted', '7', 'No job'])
  await expect(guest(page, 251)).toContainText('Never')
  await expect(guest(page, 901)).toContainText('template')
  await expect(guest(page, 901)).not.toContainText('Never')
  await guest(page, 210).getByRole('link', { name: 'erp1' }).click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/210\/backups$/)
})

test('not covered by any job: a notice names the guests, templates apart; none when every guest is covered', async ({ page }) => {
  await open(page, backups())
  await expect(page.getByTestId('uncovered')).toContainText('No scheduled job backs up web1 (251), crm1 (214).')
  await expect(page.getByTestId('uncovered')).toContainText('Also templates: ubuntu-template (901).')
  const d = backups()
  d.guests = d.guests.map((g) => ({ ...g, covered: true, jobs: ['backup-nightly'] }))
  await open(page, d)
  await expect(page.getByTestId('uncovered')).toHaveCount(0)
  await expect(page.getByTestId('sum-uncovered')).toHaveCount(0)
})

test('a guest that only a disabled job names is not shown as covered', async ({ page }) => {
  const d = backups()
  d.guests[0] = { ...d.guests[0], jobs: [], covered: true }
  await open(page, d)
  await expect(guest(page, 218)).toContainText('Disabled job only')
  await expect(page.getByTestId('uncovered-paused')).toContainText('Only a disabled job names shop1 (218), so nothing backs it up on a schedule.')
  await expect(page.getByTestId('sum-paused')).toHaveText('1covered only by a disabled job')
})

test('jobs: view only; failed, unknown with its reason, and a disabled job that never ran is not OK', async ({ page }) => {
  await open(page, backups())
  await expect(job(page, 'backup-nightly')).toContainText('All guests except crm1, web1')
  await expect(job(page, 'backup-nightly').getByTestId('job-result')).toHaveText('Failed')
  await expect(job(page, 'backup-nightly').getByTestId('job-why')).toHaveText('node2: job errors')
  await expect(job(page, 'backup-nightly').getByRole('link', { name: 'Task log of Nightly' })).toHaveAttribute('href', /\/c\/acme-lab\/activity\?task=UPID/)
  await job(page, 'backup-nightly').locator('summary').click()
  await expect(job(page, 'backup-nightly').locator('details')).toContainText('erp1, shop1, files1')
  await expect(job(page, 'backup-weekly').getByTestId('job-result')).toHaveText('Unknown')
  await expect(job(page, 'backup-weekly').getByTestId('job-why')).toHaveText('Two jobs started in the same second')
  await expect(job(page, 'backup-old')).toContainText('Pool archive, only on node3')
  await expect(job(page, 'backup-old')).toContainText('None, disabled')
  await expect(job(page, 'backup-old').getByTestId('job-result')).toHaveText('Unknown')
  await expect(page.getByTestId('backups-jobs').getByRole('button')).toHaveCount(0)
  await expect(page.getByTestId('jobs-limits')).toHaveText('OK can be wrong if a job was changed, or a node left the cluster, since the run.')
})

test('a run that finished with warnings is not a plain OK', async ({ page }) => {
  const d = backups()
  d.jobs[1].last = { state: 'ok', started: AT - 8 * 3600, ended: AT - 7 * 3600, upid: null, why: 'node2: finished with warnings' }
  await open(page, d)
  await expect(job(page, 'backup-weekly').getByTestId('job-result')).toHaveText('OK, with warnings')
  await expect(job(page, 'backup-weekly').getByTestId('job-why')).toHaveText('node2: finished with warnings')
})

test('a backup dated in the future is named, with no age', async ({ page }) => {
  const d = backups()
  const ctime = AT + 300 * 86400
  d.guests[0] = { ...d.guests[0], last: { ...d.guests[0].last, ctime } }
  d.guests[1] = { ...d.guests[1], last: { ...d.guests[1].last, ctime } }
  await open(page, d)
  // Fresh by the API's clock, which is up to 5 minutes later than the listing: perhaps because of this very backup.
  await expect(guest(page, 218)).toContainText('Dated in the future')
  await expect(guest(page, 218)).not.toContainText(/earlier one|late/)
  await expect(guest(page, 210)).toContainText('Dated in the futurelate: no other recent one')
})

test('the jobs unreadable, the coverage readable: a disabled job may be all there is, and the page says so', async ({ page }) => {
  const d = noJobsRead()
  d.guests = backups().guests.map((g) => ({ ...g, jobs: [] }))
  await open(page, d)
  await expect(guest(page, 218)).toContainText('Unknown: a disabled job also counts')
  await expect(page.getByTestId('backups-guests')).not.toContainText('Covered')
  await expect(page.getByTestId('sum-uncovered')).toHaveText('2not covered by a job; there may be more, because a disabled job also counts as cover')
  await expect(page.getByTestId('jobs-limits')).toHaveCount(0)
})

test('a run that was found but is not certain stays Unknown, with its time, reason and log', async ({ page }) => {
  const d = backups()
  const why = 'The task history of node1 may no longer go back to this run: a failed part could be missing'
  d.jobs[1].last = { state: 'unknown', started: AT - 8 * 3600, ended: AT - 7 * 3600, upid: 'UPID:node2:00000FA0:00002328:6AC20000:vzdump::root@pam:', why }
  await open(page, d)
  const j = job(page, 'backup-weekly')
  await expect(j.getByTestId('job-result')).toHaveText('Unknown')
  await expect(j.getByTestId('job-why')).toHaveText(why)
  await expect(j).toContainText('started 2026-10-05 00:16 UTC, took 1 h 0 m')
  await expect(j.getByRole('link', { name: /^Task log of/ })).toBeVisible()
  await expect(j).not.toContainText('OK')
})

test('deleted guests: Restore opens the existing dialog for a new VM; a container backup says why not', async ({ page }) => {
  await open(page, backups())
  const vm = page.locator('[data-testid=backups-deleted-row][data-vmid="330"]')
  await expect(vm).toContainText('oldshop1')
  const ct = page.locator('[data-testid=backups-deleted-row][data-vmid="331"]')
  await expect(ct).toContainText('Name unknown')
  await expect(ct.getByTestId('deleted-restore')).toHaveAttribute('aria-disabled', 'true')
  await expect(ct).toContainText('container backups are out of scope')
  await vm.getByTestId('deleted-restore').click()
  const dlg = page.getByRole('dialog', { name: 'Restore backup' })
  await expect(dlg).toContainText('backup-a-enc:backup/vm/330/2026-08-28T20:16:40Z')
  await expect(dlg.getByTestId('restore-mode-overwrite')).toBeDisabled()
  await dlg.getByRole('button', { name: 'Cancel' }).click()
  await expect(dlg).toHaveCount(0)
  expect(await writes(page)).toEqual([])
})

test('a viewer sees everything, and one note says why Restore is off', async ({ page }) => {
  await open(page, backups(), { role: 'viewer' })
  await expect(page.getByTestId('backups-guest')).toHaveCount(6)
  await expect(page.getByTestId('deleted-gate')).toContainText('You can look, not change')
  const b = page.locator('[data-vmid="330"]').getByTestId('deleted-restore')
  await expect(b).toHaveAttribute('aria-disabled', 'true')
  await expect(b).toHaveAttribute('aria-describedby', /^deleted-gate( |$)/)  // (the tooltip adds its own)
})

test('no ops token: the backups are unknown, never fresh, late or never; the jobs are still shown', async ({ page }) => {
  await open(page, noOpsToken())
  await expect(page.getByTestId('backups-unknown')).toContainText('ops token')
  for (const k of ['fresh', 'late', 'never', 'verified', 'failed']) await expect(page.getByTestId(`sum-${k}`)).toHaveCount(0)
  await expect(page.locator('[data-testid=backups-guest]:not([data-state=unknown])')).toHaveCount(0)
  await expect(guest(page, 218)).toContainText('Unknown')
  await expect(page.getByTestId('backups-page')).not.toContainText(/never backed up|all fresh/i)
  await expect(page.getByTestId('deleted-unknown')).toBeVisible()
  await expect(page.getByTestId('backups-job')).toHaveCount(3)
})

test('one storage unreadable: named, and the page says what may be missing', async ({ page }) => {
  await open(page, { ...backups(), deleted: [], errors: [{ storage: 'backup-b', error: 'No node answered' }] })
  await expect(page.getByTestId('backups-errors')).toContainText('Could not read backup-b: No node answered.')
  await expect(page.getByTestId('backups-errors')).toContainText('may have one')
  await expect(page.getByTestId('sum-never')).toHaveText('1without a backup we could find')
  await expect(guest(page, 251)).toContainText('None found')
  await expect(guest(page, 251)).not.toContainText('Never')
  await expect(page.getByTestId('deleted-none')).toHaveText('None on the storages that could be read.')
})

test('no jobs, and jobs that could not be read, are two different texts', async ({ page }) => {
  await open(page, { ...backups(), jobs: [], deleted: [] })
  await expect(page.getByTestId('jobs-none')).toContainText('This cluster has no backup job')
  await expect(page.getByTestId('deleted-none')).toContainText('None: every backup belongs to a guest')
  await open(page, noJobsRead())
  await expect(page.getByTestId('jobs-none')).toHaveCount(0)
  await expect(page.getByTestId('jobs-unknown')).toContainText('Proxmox answered 403')
  await expect(page.getByTestId('uncovered')).toHaveCount(0)
  await expect(page.getByTestId('uncovered-unknown')).toBeVisible()
  await expect(page.getByTestId('sum-uncovered')).toHaveText('How many are not covered by a job: unknown')
})

test('loading, and an API that does not answer', async ({ page }) => {
  await signIn(page)
  let go
  const held = new Promise((r) => { go = r })
  await page.route(isBackups, async (r) => { await held; await r.fulfill({ status: 503, json: { error: 'cluster_unreachable' } }) })
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-loading')).toHaveText('Reading the backups and the backup jobs…')
  go()
  await expect(page.getByRole('alert')).toContainText('Cluster unreachable')
  await expect(page.getByTestId('backups-page')).toHaveCount(0)
})

test('the way in: the tab between Storage and Nodes, the palette, the cluster tile and the Cluster menu', async ({ page }) => {
  await signIn(page)
  await page.route(isBackups, (r) => r.fulfill({ json: { data: backups(), fetched_at: AT, stale: false } }))
  await page.goto('/c/acme-lab')
  const nav = page.getByRole('navigation', { name: 'Main' })
  await expect(nav.getByRole('link')).toHaveText(['Cluster', 'Guests', 'Storage', 'Network', 'Backups', 'Nodes', 'HA', 'Activity'])
  const at = async () => { await expect(page).toHaveURL(/\/c\/acme-lab\/backups$/); await expect(page.getByTestId('backups-page')).toBeVisible(); await page.goto('/c/acme-lab') }
  await nav.getByRole('link', { name: 'Backups' }).click()
  await at()
  await page.getByTestId('agg-backups').getByRole('link').focus()  // with the keyboard
  await page.keyboard.press('Enter')
  await at()
  await page.getByTestId('agg-backups').click({ position: { x: 5, y: 5 } })  // the whole card
  await at()
  await page.getByTestId('menu-cluster').click()
  await page.getByTestId('cluster-backups').click()
  await at()
  await page.getByTestId('open-search').click()
  await page.getByRole('combobox', { name: /^Search guests/ }).fill('backups')
  await page.getByRole('option', { name: /^Backups/ }).click()
  await at()
})

for (const theme of ['light', 'dark']) {
  test(`accessible, and no sideways scroll on a phone (${theme})`, async ({ page }) => {
    await setTheme(page, theme)
    await open(page, { ...backups(), errors: [{ storage: 'backup-b', error: 'PveUnreachable' }] })
    const axe = async () => (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
    expect(await axe()).toEqual([])
    await page.setViewportSize({ width: 390, height: 844 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0)
    const region = page.getByRole('region', { name: /^Guests \(scrolls/ })
    await region.focus()
    await page.keyboard.press('ArrowRight')
    await expect.poll(() => region.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0)
    expect(await axe()).toEqual([])
  })
}

// ---- the mock's own answer: the generated example cluster ----

test('example cluster: the page and the cluster tile agree; the kept backup of a deleted guest is restored', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('agg-backups')).toContainText('2 not backed up')
  await page.getByTestId('agg-backups').getByRole('link').click()
  await expect(page.getByTestId('sum-late')).toHaveText('1late')
  await expect(page.getByTestId('late-why')).toHaveText('Mail and graphics: The run that started 2026-10-04 20:00 UTC failed without a backup of this guest')
  await expect(page.getByTestId('sum-never')).toHaveText('1never backed up')
  await expect(page.getByTestId('uncovered')).toContainText('license1')
  await expect(page.locator('[data-testid=backups-job][data-state=failed]')).toHaveCount(1)
  await expect(page.locator('[data-testid=backups-job][data-state=unknown]')).toHaveCount(2)
  const row = page.locator('[data-testid=backups-deleted-row][data-vmid="226"]')
  await row.getByTestId('deleted-restore').click()
  await page.getByTestId('restore-vmid').fill('4226')
  await page.getByRole('button', { name: 'Restore to new VM' }).click()
  await expect.poll(async () => (await writes(page)).map((w) => [w.path, w.body.archive, w.body.vmid]))
    .toEqual([['/vms/node1/restore', 'backup-a:backup/vm/226/2026-08-05T20:01:35Z', 4226]])
  await expect(page.getByTestId('toast').filter({ hasText: 'Restore to new VM 4226' }).first()).toBeVisible()
})

test('the tile claims no more than it knows, and a guest\'s own page names the nodes it does not read', async ({ page }) => {
  await signIn(page)
  await page.route((u) => u.pathname.endsWith('/cluster/overview'), async (r) => {
    const res = await r.fetch()
    const body = await res.json()
    body.data.backups = { known: true, stale: [], count: 0, hours: 36 }
    await r.fulfill({ response: res, json: body })
  })
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('agg-backups')).toContainText('None late')
  await expect(page.getByTestId('agg-backups')).not.toContainText(/fresh/i)
  await page.goto('/c/acme-lab/guests/218/backups')
  await expect(page.getByTestId('backups-elsewhere')).toContainText(/^Not read here: local on node\d.*shows them, if it can read them\.$/)
})

test('a cluster without an ops token and without jobs', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/lab2/backups')
  await expect(page.getByTestId('backups-unknown')).toContainText('ops token')
  await expect(page.getByTestId('jobs-none')).toBeVisible()
  await expect(page.getByTestId('sum-uncovered')).toContainText('not covered by a job')
})

test('screenshots', async ({ page }) => {
  test.skip(!process.env.SCREENSHOTS, 'SCREENSHOTS=1 writes docs/screenshots')
  await page.setViewportSize({ width: 1920, height: 1080 })
  await signIn(page)
  for (const theme of ['light', 'dark']) {
    await setTheme(page, theme)
    await page.goto('/c/acme-lab/backups')
    await expect(page.getByTestId('backups-page')).toBeVisible()
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `docs/screenshots/bkp01-backups-${theme}.png`, fullPage: true })
  }
})

// ---- section 4: "Held after failure" is true in both of tierguard's modes ----

test('held card and tier texts: held only with --enforce; in dry run tierguard only logs', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  const intro = page.getByTestId('held-intro')
  await expect(intro).toContainText('With --enforce, tierguard keeps off')
  await expect(intro).toContainText('In dry run, its default, it only logs; HA restarts all')
  await expect(intro).toContainText('none if it was HA master')
  await expect(intro).toContainText('The mode is not visible here')
  await page.goto('/c/acme-lab/guests/281?panel=options')
  await expect(page.getByTestId('opt-tier-note')).toContainText('only when it runs with --enforce')
  await expect(page.getByTestId('opt-tier').locator('option[value="3"]')).toHaveText('Tier 3: restarted, unless tierguard enforces and holds it')
})
