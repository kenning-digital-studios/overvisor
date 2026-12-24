// SPDX-License-Identifier: AGPL-3.0-or-later
// Not a test: SCREENSHOTS=1 npx playwright test e2e/ops01-screens.spec.js writes docs/screenshots/ops-*.png (light and
// dark), from the pve build against the mock API (e2e/mock-api.mjs; its OPS-01 data is synthetic and labelled so).
import { expect, menuItem, rowMenuItem, setTheme, test } from './helpers'

test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 }, reducedMotion: 'reduce' })
const OUT = 'docs/screenshots'

for (const scheme of ['light', 'dark']) {
  test(`OPS-01 screens ${scheme}`, async ({ page }) => {
    test.setTimeout(120_000)
    await setTheme(page, scheme)
    await page.goto('/__mock/session?role=admin&task_ms=2500')
    const shot = (name, opts = {}) => page.screenshot({ path: `${OUT}/ops-${name}-${scheme}.png`, ...opts })

    // console
    await page.goto('/guests/214')
    await page.getByRole('button', { name: 'Console', exact: true }).click()
    await expect(page.getByTestId('console')).toHaveAttribute('data-state', 'connected', { timeout: 10_000 })
    await page.waitForTimeout(400)
    await page.mouse.move(0, 0)
    await shot('console')

    // nodes, a node with the maintenance preview
    await page.goto('/nodes')
    await expect(page.getByTestId('node-card')).toHaveCount(5)
    await shot('nodes', { fullPage: true })
    await page.goto('/nodes/node4')
    await expect(page.getByTestId('disk-row').first()).toBeVisible()
    await expect(page.getByTestId('chart-cpu').locator('svg')).toBeVisible()
    await shot('node', { fullPage: true })
    await (await menuItem(page, 'node', 'maintenance-toggle')).click()  // UI-02: Node ▾
    await expect(page.getByTestId('maintenance-plan')).toContainText('HA guests move (to ')
    await shot('maintenance-preview')
    await page.keyboard.press('Escape')

    // HA
    await page.goto('/ha')
    await expect(page.getByTestId('ha-resource-row')).toHaveCount(21)
    await shot('ha', { fullPage: true })

    // storage content and the upload dialog
    await page.goto('/storage')
    await expect(page.getByTestId('content-row').first()).toBeVisible()
    await page.getByTestId('storage-content').scrollIntoViewIfNeeded()
    await shot('storage-content', { fullPage: true })
    await page.getByTestId('content-download').click()
    await page.getByTestId('download-url').fill('https://releases.example.org/os/x-26.04.iso')
    await page.getByTestId('confirm-submit').click()
    await expect(page.getByTestId('confirm-error')).toBeVisible()
    await shot('download-checksum')
    await page.keyboard.press('Escape')

    // backups and restore
    await page.goto('/guests/218/backups')  // UI-02: the Backups tab; the restore form opens in the side panel
    await (await rowMenuItem(page, page.getByTestId('backup-row').first(), 'backup-menu', 'backup-restore')).click()
    await page.getByTestId('restore-vmid').fill('4242')
    await shot('restore')
    await page.keyboard.press('Escape')

    // activity, alerts
    await page.goto('/activity')
    await expect(page.getByTestId('activity-row').first()).toBeVisible()
    await shot('activity')
    await page.getByTestId('alert-indicator').click()
    await expect(page.getByTestId('alert-row').first()).toBeVisible()
    await page.getByTestId('alert-vulns').click()
    await shot('alerts')
    await page.keyboard.press('Escape')

    // global search by UPID
    await page.keyboard.press('Control+k')
    await page.getByRole('combobox', { name: /^Search guests/ }).fill('UPID:node5')
    await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toBeVisible()
    await shot('search-task')
    await page.keyboard.press('Escape')

    // HA follow-through in the tray: VM 231 moved to node5 by HA on start
    await page.request.get('/__mock/ha?vmid=231&state=stopped')
    await page.goto('/guests/231')
    await page.getByTestId('power-main').click()  // UI-02: the split button says Start when stopped
    await page.getByTestId('inline-confirm-submit').click()
    await page.getByTestId('task-tray').click()
    const mine = page.getByTestId('task-panel').locator('[data-testid=task-row][data-mine]').first()
    await expect(mine.getByTestId('task-ha-note')).toContainText('HA moved it to node5', { timeout: 20_000 })
    await shot('ha-follow')
  })
}
