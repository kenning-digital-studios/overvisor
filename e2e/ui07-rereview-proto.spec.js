// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-07 re-review: consoleOpen no longer re-checks the console's reasons, so the
// ?do=console deep link must refuse prototype data itself (the example data build has no VM to connect to).
import { expect, test } from './helpers'

test('prototype data (the example data build): ?do=console opens no console panel', async ({ page }) => {
  await page.goto('/guests/214?do=console')
  await expect(page.getByRole('heading', { level: 1 })).toContainText('crm1')
  await page.waitForTimeout(800)
  await expect(page.getByTestId('console')).toHaveCount(0)
})
