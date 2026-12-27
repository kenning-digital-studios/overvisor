// SPDX-License-Identifier: AGPL-3.0-or-later
// Second review of BKP-03. A test whose title starts with REGRESSION showed a defect that is fixed.
import { AT, answer, backupsOf, copies, only } from './bkp03-data.mjs'
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function open(page, d, c, { dAt = AT, cAt = AT } = {}) {
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill({ json: { data: d, fetched_at: dAt, stale: false } }))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill({ json: { data: c, fetched_at: cAt, stale: false } }))
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-page')).toBeVisible()
  await expect(page.getByTestId('copies-loading')).toHaveCount(0)
}
const guest = (page, vmid) => page.locator(`[data-testid=backups-guest][data-vmid="${vmid}"]`)

// The answer about the copies is from the morning, before the next sync, and two days old; Proxmox lists two newer backups since.
for (const state of ['waiting', 'syncing']) {
  test(`REGRESSION an old second answer keeps "${state}", and the guest is no problem, though Proxmox lists newer backups`, async ({ page }) => {
    const d = only(backupsOf(), 215)
    d.guests[0].last.ctime += 2 * 86400
    const c = only(copies(), 215)
    c.guests[0].copies[1].state = state
    await open(page, d, c, { dAt: AT + 2 * 86400, cAt: AT })
    await page.getByTestId('problems-only').click()
    await expect(guest(page, 215)).toHaveCount(1)
    await expect(guest(page, 215).locator('[data-location="pbs-a/copy-s3"]')).toContainText('Unknown')
  })
}

test('nothing is said only on hover: no title, no tooltip, in any answer of the route', async ({ page }) => {
  for (const name of ['down', 'refused', 'copy_forbidden', 'primary_unread', 'sync_failed', 'sync_warnings', 'failed_jobs', 'push_elsewhere', 'second_down', 'pull_from_unknown']) {
    await open(page, backupsOf(), answer(name))
    const root = page.getByTestId('backups-page')
    await expect(root.locator('[title], [role=tooltip], abbr')).toHaveCount(0)
    const text = await root.innerText()
    for (const loc of await root.locator('[data-tone]').all()) { await loc.hover(); break }
    expect(await root.innerText()).toBe(text)
    expect(text).not.toMatch(/\b36\b/)
  }
})

test('REGRESSION a guest that is late by the 36 hours has no reason on the page when another one is late because of a run', async ({ page }) => {
  const d = only(backupsOf(), 205, 210)
  Object.assign(d.guests[0], { late: true, late_job: 'backup-d4976eeb-6649', late_why: 'It was due at 2026-11-18 10:00 UTC and did not run', due: AT - 1200 })
  Object.assign(d.guests[1], { late: true, late_job: null, late_why: null, due: null })
  await open(page, d, only(copies(), 205, 210))
  await expect(page.getByTestId('sum-late')).toContainText('2late')
  await expect(page.getByTestId('backups-page')).toContainText('36 h')
})
