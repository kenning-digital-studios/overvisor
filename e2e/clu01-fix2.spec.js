// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01 re-review fixes: N1 (WCAG 2.5.3: each grade chip's accessible name contains its visible text) and N2 (the
// N+1 model line says a pinned HA guest fails N+1).
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })

async function signIn(page) {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
}

const name = (loc) => loc.evaluate((el) => el.getAttribute('aria-label'))
const shown = async (loc) => (await loc.innerText()).replace(/\s+/g, ' ').trim()

test('desktop: every grade chip is named with its visible text', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await signIn(page)
  await page.goto('/c/acme-lab')
  for (const id of ['topbar-grade', 'header-grade']) {
    const chip = page.getByTestId(id)
    await expect(chip).toBeVisible()
    const visible = await shown(chip)
    expect(visible).toMatch(/Balanced/)  // N1-01 §D: the state, not a score
    expect(await name(chip)).toContain(visible)
  }
  await expect(page.getByTestId('topbar-grade')).toHaveAccessibleName('Balance Balanced: 6.0 % · at or below 15 %')
  await page.goto('/clusters')
  const card = page.getByTestId('card-grade').first()
  expect(await name(card)).toContain(await shown(card))
})

test('phone: the top-bar chip shows the state, and its name contains it', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/c/acme-lab/guests')
  const chip = page.getByTestId('topbar-grade')
  expect(await shown(chip)).toBe('Balanced')
  expect(await name(chip)).toContain('Balanced')
})

// N2 (the N+1 model line) went with the every-guest N+1 (N1-01 §D).

// Verification V3: the header chip's link (the focusable element) is named with the visible text.
test('the cluster header link is named with the chip\'s visible text and says where it goes', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await signIn(page)
  await page.goto('/c/acme-lab')
  const link = page.locator('a[href="#balance"]').filter({ has: page.getByTestId('header-grade') })
  await expect(link).toHaveAccessibleName('Balance · Balanced: go to the Balance panel')
})
