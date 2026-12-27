// SPDX-License-Identifier: AGPL-3.0-or-later
// Review of BKP-03. A test whose title starts with REGRESSION showed a defect that is fixed since.
// The answers are shaped as the API builder's own tests say the route answers (api/tests/test_bkp02.py on bkp-02-api).
import { AT, backupsOf, copies, only } from './bkp03-data.mjs'
import { NOT_CONNECTED } from '../src/data/demoCopies.js'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const env = (data, at = AT) => ({ json: { data, fetched_at: at, stale: false } })
async function open(page, d, c, at = AT) {
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(d, at)))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(c.status ? c : env(c)))
  await page.goto('/c/acme-lab/backups')
}
const guest = (page, vmid) => page.locator(`[data-testid=backups-guest][data-vmid="${vmid}"]`)
const line = (page, vmid, key) => guest(page, vmid).locator(`[data-testid=copy-line][data-location="${key}"]`)
const healthy = () => only(backupsOf(), 205)
const noOps = () => ({ ...healthy(), known: false, why: 'Backups are listed with the ops token, which this cluster does not have', guests: healthy().guests.map((g) => ({ ...g, last: null, count: 0, late: false })) })

/** What the route really answers when the server is down: no sync job is known, so no copy location exists (assert_unknown). */
const down = () => copies((c) => {
  const why = 'The backup server does not answer'
  Object.assign(c.servers[0], { known: false, why, version: null, datastores: [], syncs: [] })
  c.locations = c.locations.slice(0, 1)
  c.errors = [{ location: 'pbs-a/vault', error: why }]
  for (const g of c.guests) g.copies = [{ location: 'pbs-a/vault', count: null, first: null, last: null, verified: null, encrypted: null, state: null, behind: null, why: null }]
})
const problems = async (page) => { await page.getByTestId('problems-only').click(); return page.getByTestId('backups-guests').innerText() }

test('REGRESSION the backup server is down, as the API says it: no guest may be called free of problems', async ({ page }) => {
  await open(page, healthy(), down())
  await expect(page.getByTestId('copies-errors')).toBeVisible()
  expect(await problems(page)).not.toContain('No guest has a problem')
})

test('REGRESSION nothing could be read: "No guest has a problem" is good news from a missing answer', async ({ page }) => {
  await open(page, noOps(), NOT_CONNECTED)
  await expect(page.getByTestId('backups-unknown')).toBeVisible()
  expect(await problems(page)).not.toContain('No guest has a problem')
})

test('REGRESSION the second answer failed: "No guest has a problem" though every copy is unknown', async ({ page }) => {
  await open(page, healthy(), { status: 503, json: { error: 'cluster_unreachable' } })
  await expect(page.getByTestId('copies-failed')).toBeVisible()
  expect(await problems(page)).not.toContain('No guest has a problem')
})

for (const [what, answer] of [['no lists', { configured: true }], ['lists that are null', { configured: true, servers: null, locations: null, guests: null, errors: null }]]) {
  test(`REGRESSION a malformed second answer (${what}) takes the whole page away`, async ({ page }) => {
    await open(page, healthy(), answer)
    await expect(guest(page, 205)).toContainText('2026-11-17 19:00 UTC', { timeout: 5000 })
  })
}

test('REGRESSION a guest that the second answer leaves out is not counted: all synced, in green', async ({ page }) => {
  await open(page, only(backupsOf(), 205, 210), only(copies(), 205))
  await expect(guest(page, 210)).toContainText('vault on 10.20.0.44')
  await expect(page.getByTestId('copy-synced')).not.toHaveText('1of 1 synced')
})

test('REGRESSION an old second answer: "Synced" though Proxmox lists a newer backup than the one that was compared', async ({ page }) => {
  const d = healthy()
  const newer = 1794942000 + 86400
  d.guests[0].last.ctime = newer
  await open(page, d, only(copies(), 205), newer + 3600)
  await expect(guest(page, 205)).toContainText('2026-11-18 19:00 UTC')
  await expect(line(page, 205, 'pbs-a/copy-s3')).not.toContainText('Synced')
})

test('REGRESSION a copy in a namespace below the job\'s own does not say when the next sync is', async ({ page }) => {
  // test_a_sync_without_max_depth_copies_the_namespaces_below: the job has ns "", the location "acme/lab"
  await open(page, only(backupsOf(), 215), copies((c) => {
    for (const l of c.locations) { l.key += '/acme/lab'; l.ns = 'acme/lab'; l.label += '/acme/lab'; if (l.from) l.from += '/acme/lab' }
    for (const g of c.guests) for (const x of g.copies) x.location += '/acme/lab'
  }))
  await expect(line(page, 215, 'pbs-a/copy-s3/acme/lab')).toContainText('Waiting')
  await expect(line(page, 215, 'pbs-a/copy-s3/acme/lab')).toContainText('next sync 19 Nov 02:30')
})

test('REGRESSION a cluster storage on the copy itself: the copy is shown twice', async ({ page }) => {
  // test_a_copy_the_cluster_has_a_storage_for_is_still_a_copy; the listing's newest is then the copy's ("offsite" > "backup-a")
  const d = healthy()
  Object.assign(d.guests[0].last, { volid: 'offsite:backup/vm/205/x', location: 'copy-s3 on 10.20.0.44' })
  await open(page, d, only(copies((c) => { c.locations[1].storages = ['offsite'] }), 205))
  await expect(guest(page, 205).getByTestId('copy-line')).toHaveCount(2)
})

test('REGRESSION an entry of errors that is not a failed read is called one', async ({ page }) => {
  await open(page, healthy(), only(copies((c) => { c.errors = [{ location: 'pbs-a/vault', error: 'Sync job push-x copies this to a backup server that is not set up here: whether the copies are current is not known' }] }), 205))
  await expect(page.getByTestId('copies-errors')).toContainText('push-x')
  await expect(page.getByTestId('copies-errors')).not.toContainText('Could not read')
})

test('REGRESSION the Cluster tile names 36 hours as the rule', async ({ page }) => {
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('agg-backups')).toBeVisible()
  await expect(page.getByTestId('agg-backups')).not.toContainText('within 36 h')
})

const STATES = {
  copies: [() => backupsOf(), () => copies()], down: [() => backupsOf(), down], off: [() => backupsOf(), () => NOT_CONNECTED],
  failed: [() => backupsOf(), () => ({ status: 503, json: { error: 'cluster_unreachable' } })],
  noOps: [noOps, () => copies()], empty: [() => ({ ...backupsOf(), guests: [] }), () => ({ ...copies(), guests: [] })],
}
for (const theme of ['light', 'dark']) for (const width of [390, 768, 1440]) {
  test(`every state, ${theme}, ${width} px: the page does not scroll sideways, and nothing is in a title or a tooltip`, async ({ page }) => {
    await setTheme(page, theme)
    await page.setViewportSize({ width, height: 900 })
    for (const [name, [d, c]] of Object.entries(STATES)) {
      await open(page, d(), c())
      await expect(page.getByTestId('guests-count'), name).toBeVisible()
      await expect(page.getByTestId('copies-loading')).toHaveCount(0)
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), name).toBeLessThanOrEqual(0)
      const main = page.getByTestId('backups-page')
      expect(await main.locator('[title], [role=tooltip], abbr').count(), name).toBe(0)
      expect(await main.locator('[data-tone=good]').evaluateAll((els) => els.map((e) => e.textContent).filter((t) => !['OK', 'Verified', 'Synced'].includes(t))), name).toEqual([])
      if (process.env.REVIEW_SHOTS) await page.screenshot({ path: `${process.env.REVIEW_SHOTS}/${name}-${theme}-${width}.png`, fullPage: true })
    }
  })
}

test('with the keyboard alone: filter, switch, table, guest, job; each shows its focus', async ({ page }) => {
  await open(page, backupsOf(), copies())
  await page.getByTestId('guests-filter').focus()
  const seen = []
  for (let i = 0; i < 6; i += 1) {
    await page.keyboard.press('Tab')
    seen.push(await page.evaluate(() => { const e = document.activeElement; const s = getComputedStyle(e); return { what: e.getAttribute('aria-label') ?? e.textContent.trim(), ring: s.boxShadow !== 'none' || s.outlineStyle !== 'none' } }))
  }
  expect(seen.map((s) => s.what)).toEqual(['Problems only', 'Guests (scrolls sideways when wider than the window)', 'new1', 'Every night', 'old1', 'Every night'])
  expect(seen.every((s) => s.ring)).toBe(true)
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/#job-backup-d4976eeb-6649$/)
})
