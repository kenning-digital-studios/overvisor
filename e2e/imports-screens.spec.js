// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: pictures of the Import tab, the details and the dialog from the example cluster, into the folder that SHOTS names:
//   SHOTS=/some/folder npx playwright test e2e/imports-screens.spec.js
import { expect, setTheme, test } from './helpers'

test.skip(!process.env.SHOTS, 'set SHOTS=<folder>')
test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

for (const [scheme, phone] of [['light', false], ['dark', false], ['light', true]]) {
  test(`import ${scheme}${phone ? ' phone' : ''}`, async ({ page }) => {
    await setTheme(page, scheme)
    if (phone) await page.setViewportSize({ width: 390, height: 844 })
    await page.request.get('/__mock/session?role=admin')
    const shot = async (name) => {
      await page.mouse.move(0, 0)
      await page.waitForTimeout(700)
      await page.screenshot({ path: `${process.env.SHOTS}/import-${name}-${phone ? 'phone' : 'desktop'}-${scheme}.png` })
    }
    await page.goto('/storage')
    await page.getByTestId('content-kind-import').click()
    const row = page.getByTestId('content-row').filter({ hasText: 'files2-win.ova' })
    await row.waitFor()
    if (scheme === 'dark') {
      await page.getByTestId('storage-content').evaluate((e) => e.scrollIntoView({ block: 'end' }))
      await row.getByTestId('import-open').click()
      await expect(page.getByTestId('import-description')).toBeVisible()
      await shot('details')
      await page.keyboard.press('Escape')
    }
    if (phone) { await page.getByTestId('storage-content').evaluate((e) => e.scrollIntoView({ block: 'end' })); await shot('tab') }
    await row.getByTestId('import-start').click()
    await expect(page.getByTestId('import-plan')).toBeVisible()
    if (!phone) await page.setViewportSize({ width: 1440, height: 1500 })
    await shot('dialog')
  })
}

for (const [scheme, phone] of [['light', false], ['dark', false], ['light', true]]) {
  test(`several VMs of an ESXi host ${scheme}${phone ? ' phone' : ''}`, async ({ page }) => {
    await setTheme(page, scheme)
    if (phone) await page.setViewportSize({ width: 390, height: 844 })
    await page.request.get('/__mock/session?role=admin')
    await page.request.get('/__mock/imp01?esxi=1')
    await page.goto('/storage?tab=import#storage-content')
    await page.getByTestId('content-storage').selectOption('esxi-lab')
    await page.getByTestId('import-tick-all').check()
    const shot = async (name) => {
      await page.mouse.move(0, 0)
      await page.waitForTimeout(700)
      await page.screenshot({ path: `${process.env.SHOTS}/s3-${name}-${phone ? 'phone' : 'desktop'}-${scheme}.png` })
    }
    await page.getByTestId('storage-content').evaluate((e) => e.scrollIntoView({ block: 'end' }))
    if (scheme === 'light' && !phone) await shot('list')
    await page.getByTestId('import-many-open').click()
    await expect(page.getByTestId('import-many-submit')).not.toHaveAttribute('aria-disabled', 'true')
    await shot('several')
  })
}
