// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent review of BKP-08: the table of deleted guests for somebody who may only look, and its names for a screen reader.
import { AT, backupsOf, copies } from './bkp03-data.mjs'
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })
const env = (data) => ({ json: { data, fetched_at: AT, stale: false } })
async function open(page, d, c, role) {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(d)))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(env(c)))
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-deleted')).toBeVisible()
}

test('a viewer: every Restore is off and says why, and sends nothing', async ({ page }) => {
  await open(page, backupsOf(), copies(), 'viewer')
  await expect(page.getByTestId('deleted-gate')).toHaveCount(1)
  for (const name of ['Restore intra1 (250)', 'Restore guest (260)']) {
    const button = page.getByRole('button', { name })
    await expect(button).toHaveAttribute('aria-disabled', 'true')
    await expect(button).toHaveAccessibleDescription(/You can look, not change/)
    await button.click({ force: true })
  }
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('the table for a screen reader: its name, a row header for each guest, and every cell under its column', async ({ page }) => {
  await open(page, backupsOf(), copies(), 'admin')
  const table = page.getByTestId('backups-deleted')
  await expect(page.getByRole('region', { name: /^Deleted guests \(scrolls/ })).toHaveCount(1)
  await expect(table.getByRole('rowheader')).toHaveCount(2)
  const wrong = await table.evaluate((t) => {
    const heads = [...t.tHead.rows[0].cells].map((c) => c.getBoundingClientRect().left)
    return [...t.tBodies].flatMap((b) => [...b.rows[1].cells].map((c, i) => Math.abs(c.getBoundingClientRect().left - heads[4 + i]))).filter((d) => d > 1)
  })
  expect(wrong).toEqual([])
})
