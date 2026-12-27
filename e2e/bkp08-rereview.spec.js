// SPDX-License-Identifier: AGPL-3.0-or-later
// Second look at BKP-08, fix round 1: a server that is down is in `errors` now, and the page still says it in the same places as before.
import { AT, answer, backupsOf } from './bkp03-data.mjs'
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })
const env = (data) => ({ json: { data, fetched_at: AT, stale: false } })

test('a second server that is down: the same page with and without its entry in `errors`', async ({ page }) => {
  const said = []
  for (const errors of [answer('second_down').errors, []]) {
    await page.unrouteAll()
    await page.goto('/__mock/session?role=viewer&task_ms=600')
    await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(backupsOf())))
    await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(env({ ...answer('second_down'), errors })))
    await page.goto('/c/acme-lab/backups')
    await expect(page.getByTestId('server-unread')).toHaveCount(1)
    await expect(page.getByTestId('copies-errors')).toHaveCount(0)
    await expect(page.getByTestId('deleted-unknown')).toHaveCount(1)
    said.push(await page.getByTestId('backups-page').innerText())
  }
  expect(said[0]).toBe(said[1])
})
