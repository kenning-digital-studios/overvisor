// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 re-review: the top-bar grade chip at phone width shows the score only;
// its accessible name must still carry the grade.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })

test('phone width: the top-bar chip shows the state, its name keeps the detail (N1-01: no score)', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.goto('/c/acme-lab/guests')
  const chip = page.getByTestId('topbar-grade')
  expect((await chip.innerText()).trim()).toBe('Balanced')
  await expect(chip).toHaveAccessibleName('Balance Balanced: 6.0 % · at or below 15 %')
  await expect(page.getByRole('link', { name: /Balance Balanced/ })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
})
