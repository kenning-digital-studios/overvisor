// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-04: accessibility and keyboard checks of the Virtual machines table.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`

test.describe('live build (mock API)', () => {
  test.use({ baseURL: LIVE })
  const node1 = async (page) => {
    await page.goto('/__mock/session?role=admin&task_ms=1200')
    await page.goto('/nodes/node1')
    const sec = page.getByTestId('node-ha')
    await expect(sec.getByTestId('guest-row')).toHaveCount(11)
    return sec
  }

  for (const scheme of ['light', 'dark']) {
    for (const width of [1600, 390]) {
      test(`axe ${scheme} ${width}px: the Virtual machines table`, async ({ page }) => {
        await page.setViewportSize({ width, height: 900 })
        await page.emulateMedia({ reducedMotion: 'reduce' })
        await setTheme(page, scheme)
        await node1(page)
        const r = await new AxeBuilder({ page }).include('[data-testid="node-ha"]')
          .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
        expect(r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)).toEqual([])
      })
    }
  }

  test('keyboard: the sort buttons are reachable and sort with Enter and Space', async ({ page }) => {
    const sec = await node1(page)
    const btn = sec.locator('th[data-col="vmid"] button')
    await btn.focus()
    await page.keyboard.press('Enter')
    await expect(sec.locator('th[data-col="vmid"]')).toHaveAttribute('aria-sort', 'ascending')
    await page.keyboard.press('Space')
    await expect(sec.locator('th[data-col="vmid"]')).toHaveAttribute('aria-sort', 'descending')
    await expect(sec.locator('th[data-col="name"]')).toHaveAttribute('aria-sort', 'none')
    await expect(sec.locator('table thead th[scope="col"]')).toHaveCount(11)
  })
})

// (Checked, not a finding: the example-data build does not render the node sections at all ("Node details, charts, disks
// and updates come from the API"), so the plan's null there never shows a spinner.)
test.describe('example-data build', () => {
  test.use({ baseURL: `http://127.0.0.1:${Number(process.env.PW_PORT) || 4173}` })
  test('ok: no Virtual machines section and no endless Loading on the example-data build', async ({ page }) => {
    await page.goto('/nodes/node1')
    await expect(page.getByRole('heading', { level: 1, name: 'node1' })).toBeVisible()
    await expect(page.getByTestId('node-ha')).toHaveCount(0)
    await expect(page.getByRole('status').filter({ hasText: 'Loading' })).toHaveCount(0)
  })
})
