// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: `npm run screenshots` writes docs/screenshots/ (1920 px, light and dark).
import { expect, headerAction, setTheme, test } from './helpers'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 (npm run screenshots)')
// Reduced motion so the bars are drawn at their value, not mid-animation.
test.use({ viewport: { width: 1920, height: 1080 }, reducedMotion: 'reduce' })

const OUT = 'docs/screenshots'

/** Wait until every bar has its final width (shop1's memory bar at 91.2%) and nothing is transitioning. */
async function settled(page) {
  const fill = page.locator('tr[data-vmid="218"] [data-testid=mem-bar] span')
  await expect.poll(() => fill.evaluate((el) => el.style.width)).toMatch(/^91\.2/)
  await expect.poll(() => fill.evaluate((el) => Math.round(el.getBoundingClientRect().width / el.parentElement.getBoundingClientRect().width * 100))).toBe(91)
}
for (const scheme of ['dark', 'light']) {
  test(`screens ${scheme}`, async ({ page }) => {
    await setTheme(page, scheme)
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto('/guests')
    await expect(page.getByTestId('guest-table')).toBeVisible()
    await settled(page)
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/guests-${scheme}.png`, fullPage: true })

    // SCR-03: node cards with the node5 and node1 memory tooltips.
    const cards = page.getByRole('region', { name: 'Nodes' })
    for (const n of ['node5', 'node1']) {
      await page.mouse.move(0, 0)
      await page.getByTestId(`node-state-mem-${n}`).hover()
      await expect(page.getByRole('tooltip')).toHaveCount(1)
      await expect(page.getByRole('tooltip')).toContainText(n === 'node5' ? 'Swap 6.5 GiB of 16.0 GiB in use' : 'Only 18% of memory available')
      const box = await cards.boundingBox()
      await page.screenshot({ path: `${OUT}/node-cards-${n}-${scheme}.png`, clip: { x: 0, y: Math.max(0, box.y - 16), width: 1920, height: box.height + 220 } })
    }
    await page.mouse.move(0, 0)

    await page.goto('/guests?f=attention')
    await expect(page.getByTestId('guests-calm')).toBeVisible()
    await page.screenshot({ path: `${OUT}/needs-attention-${scheme}.png` })

    await page.evaluate(() => localStorage.setItem('pm:guests:group:v1', '"node"'))
    await page.goto('/guests')
    await page.getByTestId('templates-toggle').click()
    await settled(page)
    await page.locator('tr[data-vmid="218"] td').nth(4).hover()  // scrolls the row into view
    await page.evaluate(() => window.scrollTo(0, 0))
    await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(0)
    await page.screenshot({ path: `${OUT}/guests-grouped-${scheme}.png`, fullPage: true })
    await page.evaluate(() => localStorage.removeItem('pm:guests:group:v1'))

    await page.goto('/storage')
    await page.getByRole('button', { name: 'Show per-node breakdown for local', exact: true }).click()
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/storage-${scheme}.png`, fullPage: true })

    await page.goto('/guests/290')
    await expect(page.getByTestId('chart-cpu').locator('svg')).toBeVisible()
    await page.getByRole('button', { name: 'Migrate' }).hover()
    await expect(page.getByRole('tooltip')).toBeVisible()
    await page.screenshot({ path: `${OUT}/vm-290-${scheme}.png`, fullPage: true })

    await page.goto('/guests/218')
    await expect(page.getByTestId('chart-cpu').locator('svg')).toBeVisible()
    await page.getByTestId('pressure-toggle').click()  // UI-02: the pressure line opens into its chart
    await expect(page.getByTestId('chart-pressure').locator('svg.recharts-surface').first()).toBeVisible()
    await page.mouse.move(0, 0)
    await expect(page.getByRole('tooltip')).toHaveCount(0)  // it would cover the tabs
    await page.screenshot({ path: `${OUT}/vm-218-${scheme}.png`, fullPage: true })

    await page.goto('/guests/251')
    await (await headerAction(page, 'migrate')).click()
    await page.getByRole('dialog').getByTestId('target-node5').click()
    await page.screenshot({ path: `${OUT}/migrate-warning-${scheme}.png` })
  })
}
