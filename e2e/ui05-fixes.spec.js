// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 review fixes against the mock API: F2 (?case=bounds: what the API's caps leave out is counted on screen), L1
// (the Origin text on the same line as the rest of the row), L2 (an unmatched warning's index next to its file).
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const open = async (page, c) => {
  await page.goto('/__mock/session?role=viewer')
  if (c) await page.request.get(`/__mock/apt?case=${c}`)
  await page.goto('/nodes/node1')
  return page.getByTestId('node-subscription')
}

test('F2: past every cap, the rows and cells say how many are not shown', async ({ page }) => {
  const sec = await open(page, 'bounds')
  await expect(sec.getByTestId('repo-row')).toHaveCount(200)
  await expect(sec.getByTestId('repo-more')).toHaveText(['9 more repositories not shown', '5 more warnings not shown', '3 more errors not shown'])
  const third = sec.getByTestId('repo-row').nth(2)
  await expect(third.locator('[data-cell="uri"] [data-testid="repo-more-cell"]')).toHaveText('2 more not shown')
  await expect(third.locator('[data-cell="warning"] [data-testid="repo-more-cell"]')).toHaveText('3 more not shown')
  await expect(third.locator('[data-cell="warning"] .text-amber-800, [data-cell="warning"] .dark\\:text-amber-300')).toHaveCount(20)
})

test('F2: the example data is not cut: no count anywhere', async ({ page }) => {
  const sec = await open(page)
  await expect(sec.getByTestId('repo-row')).toHaveCount(7)
  await expect(sec.getByTestId('repo-more')).toHaveCount(0)
  await expect(sec.getByTestId('repo-more-cell')).toHaveCount(0)
})

test('L1: Origin sits on the same line as URI, Suites, File', async ({ page }) => {
  const sec = await open(page)
  const row = sec.getByTestId('repo-row').first()
  const tops = await row.evaluate((tr) => ['origin', 'uri', 'suites', 'components', 'enabled', 'file'].map((c) => {
    const r = document.createRange()
    r.selectNodeContents(tr.querySelector(`[data-cell="${c}"]`))
    return Math.round(r.getClientRects()[0].top)
  }))
  expect(Math.max(...tops) - Math.min(...tops)).toBeLessThanOrEqual(2)
})

test("L2: the unmatched warning's row shows Proxmox's index next to the file", async ({ page }) => {
  const sec = await open(page, 'broken')
  await expect(sec.getByTestId('repo-row')).toHaveCount(7)
  const f = sec.getByTestId('repo-unmatched').locator('[data-cell="file"]')
  await expect(f.locator('[aria-hidden="true"]')).toHaveText('gone.list')
  await expect(f).toContainText('index 3')
})
