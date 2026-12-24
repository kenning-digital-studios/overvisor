// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 re-review: FINDING tests each prove a problem that was found and is now fixed.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })

test('FINDING V3: the cluster header\'s grade link is named with its visible text (WCAG 2.5.3)', async ({ page }) => {
  // The header chip sits inside <a href="#balance" aria-label="Go to the balance rating">: the link is what takes
  // focus and what a voice-control user names, and its aria-label replaces the chip's. The fix's test reads the inner
  // span's aria-label attribute, not the link's accessible name.
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  await page.goto('/c/acme-lab')
  const chip = page.getByTestId('header-grade')
  const visible = (await chip.innerText()).replace(/\s+/g, ' ').trim()
  expect(visible).toBe('Balance · Balanced')  // N1-01 §D
  const link = page.locator('a[href="#balance"]').filter({ has: chip })
  await expect(link).toHaveAccessibleName(new RegExp(visible.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
})
