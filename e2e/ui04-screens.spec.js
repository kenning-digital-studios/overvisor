// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: SCREENSHOTS=1 npx playwright test e2e/ui04-screens.spec.js writes docs/screenshots/ui04-node1-<phase>-
// <scheme>.png: node1's guest section (UI-04), light and dark, from the pve build against the mock API
// (template 903 on node1). UI04_PHASE=before names the files for a run from a checkout before UI-04.
import { expect, setTheme, test } from './helpers'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 }, reducedMotion: 'reduce' })
const PHASE = process.env.UI04_PHASE || 'after'

for (const scheme of ['light', 'dark']) {
  test(`UI-04 node1 section ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.goto('/__mock/session?role=admin&task_ms=1200')
    await page.request.get('/__mock/template903?node=node1')
    await page.goto('/nodes/node1')
    const sec = page.getByTestId('node-ha')
    await expect(sec).toBeVisible()
    if (PHASE === 'after') await expect(sec.getByTestId('guest-row')).toHaveCount(12)
    else await expect(sec.getByTestId('maintenance-plan')).toBeVisible()
    await page.mouse.move(0, 0)
    await sec.screenshot({ path: `docs/screenshots/ui04-node1-${PHASE}-${scheme}.png` })
    if (PHASE === 'after') {
      await page.setViewportSize({ width: 390, height: 844 })
      // below the sticky header (236 px tall at this width)
      await sec.evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 250))
      await page.screenshot({ path: `docs/screenshots/ui04-node1-narrow-${scheme}.png` })
    }
  })
}
