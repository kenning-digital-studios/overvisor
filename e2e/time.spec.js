// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test } from './helpers'

for (const tz of ['UTC', 'Asia/Tokyo', 'America/New_York']) {
  test.describe(`browser in ${tz}`, () => {
    test.use({ timezoneId: tz })
    test('timestamps render in Etc/UTC', async ({ page }) => {
      await page.goto('/guests/218')
      // Live metrics and charts come from the 10:00 example data; config and snapshots from 08:00. Both are named.
      await expect(page.getByTestId('as-of')).toHaveText('Live metrics (uptime, health, charts) as of 2026-10-05 10:00 UTC; config, disks and snapshots as of 2026-10-05 08:00 UTC.')
      await expect(page.getByText('One-minute averages, 2026-10-05 09:00 UTC to 2026-10-05 09:59 UTC.')).toBeVisible()
      const ticks = await page.getByTestId('chart-cpu').locator('.recharts-xAxis .recharts-cartesian-axis-tick-value').allTextContents()
      expect(ticks.length).toBeGreaterThan(3)
      for (const t of ticks) expect(t).toMatch(/^09:\d\d$/)
      await expect(page.locator('footer')).toContainText('config, HA and storage as of 2026-10-05 08:00 UTC')
      await expect(page.locator('footer')).toContainText('live metrics (CPU, memory, pressure, uptime) as of 2026-10-05 10:00 UTC')
      await expect(page.locator('body')).not.toContainText(/\b(JST|EDT|EST|GMT)\b/)
    })
  })
}
