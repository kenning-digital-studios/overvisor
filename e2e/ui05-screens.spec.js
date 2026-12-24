// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: SCREENSHOTS=1 npx playwright test e2e/ui05-screens.spec.js writes docs/screenshots/ui05-node1-<scheme>.png
// (the "Subscription and repositories" section, 1600 px) and ui05-node1-narrow-<scheme>.png (390 px), light and dark,
// from the pve build against the mock API serving node1's example apt/repositories. UI05_PHASE=before names the
// files for a run from a checkout before UI-05.
import { expect, setTheme, test } from './helpers'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 }, reducedMotion: 'reduce' })
const PHASE = process.env.UI05_PHASE || 'after'

for (const scheme of ['light', 'dark']) {
  test(`UI-05 node1 repositories ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/nodes/node1')
    const sec = page.getByTestId('node-subscription')
    await expect(sec).toBeVisible()
    if (PHASE === 'after') await expect(sec.getByTestId('repo-row')).toHaveCount(7)
    else await expect(sec.locator('li').first()).toBeVisible()
    await page.mouse.move(0, 0)
    await sec.screenshot({ path: `docs/screenshots/ui05-node1-${PHASE === 'after' ? '' : 'before-'}${scheme}.png` })
    if (PHASE === 'after') {
      await page.setViewportSize({ width: 390, height: 844 })
      await sec.evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 250))
      await page.screenshot({ path: `docs/screenshots/ui05-node1-narrow-${scheme}.png` })
    }
  })
}
