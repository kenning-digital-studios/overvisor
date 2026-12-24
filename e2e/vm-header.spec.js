// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, expectReason, menuItem, panel, test, tooltipWithin } from './helpers'

test.use({ viewport: { width: 1440, height: 900 } })

for (const vmid of [218, 214, 290]) {
  test(`VM ${vmid}: every header button has a name and a tooltip on hover and on keyboard focus`, async ({ page }) => {
    await page.goto(`/guests/${vmid}`)
    await expect(page.getByTestId('fact-ip')).toBeVisible()
    const buttons = page.getByTestId('vm-header').getByRole('button')
    const n = await buttons.count()
    // UI-02: Console · Power (its likely action, then the ▾ menu) · Edit Settings ▾ · Add hardware ▾ · Snapshots ▾ ·
    // Backup ▾ · Migrate… · ⋯ More. The other actions are items of those menus (tested in e2e/ui02.spec.js).
    const names = await buttons.evaluateAll((bs) => bs.map((b) => b.getAttribute('aria-label') ?? b.innerText.trim()))
    expect(names).toEqual(['Console', 'Shut down', 'Power', 'Edit Settings', 'Add hardware', 'Snapshots', 'Backup', 'Migrate…', 'More'])
    expect(n).toBe(9)
    for (let i = 0; i < n; i++) {
      const b = buttons.nth(i)
      const name = (await b.getAttribute('aria-label')) ?? (await b.innerText())
      expect(name.trim().length, `button ${i} accessible name`).toBeGreaterThan(0)
      await expect(b).toHaveAccessibleName(name)

      // Hover
      await b.hover()
      const tip = await tooltipWithin(page, 300)
      await expect(tip).toContainText(name)
      await page.mouse.move(0, 0)
      await expect(tip).toBeHidden()
    }
    // Keyboard focus: Tab through the toolbar from the first button.
    await buttons.first().focus()
    for (let i = 0; i < n; i++) {
      const b = buttons.nth(i)
      await expect(b).toBeFocused()
      const tip = await tooltipWithin(page, 300)
      const desc = await b.evaluate((el) => el.getAttribute('aria-describedby').split(' ').map((id) => document.getElementById(id)?.textContent).join(' '))
      expect(desc).toContain((await b.innerText()).trim())
      // UI-03: a disabled header button's reason is visible text under the bar, and part of its description
      if ((await b.getAttribute('aria-disabled')) === 'true') {
        const own = await b.evaluate((el) => document.getElementById(el.getAttribute('aria-describedby').split(' ')[0])?.textContent ?? '')
        expect(own.length).toBeGreaterThan(0)
        expect(desc).toContain(own)
        await expect(page.getByTestId('vm-actions-why')).toContainText(own)
        await expect(page.getByTestId('vm-actions-why')).toBeVisible()
      }
      await expect(tip).toContainText((await b.innerText()).trim())
      await page.keyboard.press('Tab')
    }
  })
}

test('disabled controls say why', async ({ page }) => {
  await page.goto('/guests/218')
  const start = await menuItem(page, 'power', 'power-start')  // UI-02: in the Power menu, disabled, not hidden
  await expect(start).toHaveAttribute('aria-disabled', 'true')
  await expectReason(page, start, 'Already running')  // UI-02b: inline under the label, no pop-up
  await page.keyboard.press('Escape')

  await page.goto('/guests/290')
  const migrate = page.getByRole('button', { name: 'Migrate' })
  await expect(migrate).toHaveAttribute('aria-disabled', 'true')
  // UI-03: the reason is shown under the action bar without hovering, and is the button's description
  await expect(page.getByTestId('vm-actions-why')).toContainText("Migrate: Bound to this host's GPU")
  await expect(page.getByTestId('vm-actions-why')).toContainText('hostpci0 0000:41:00')
  await expect(migrate).toHaveAccessibleDescription(/Bound to this host's GPU/)
})

test('header shows name, VMID, node, status, HA state and tags', async ({ page }) => {
  await page.goto('/guests/214')
  const h = page.getByTestId('vm-header')
  await expect(h.getByRole('heading', { level: 1 })).toHaveText('crm1')
  await expect(h).toContainText('VMID 214')
  await expect(page.getByTestId('vm-node')).toContainText('node4')
  await expect(h).toContainText('Running')
  await expect(page.getByTestId('vm-ha')).toContainText('started')
  for (const t of ['critical', 'app', 'ubuntu']) await expect(h.getByLabel('Tags')).toContainText(t)
  await expect(page.getByTestId('fact-ip')).toContainText('10.20.0.64/24')
  await expect(page.getByTestId('fact-snapshots')).toContainText('0')
  await page.goto('/guests/290')
  await expect(page.getByTestId('vm-ha')).toContainText('not managed')
})

test('24 h and 7 d say the data is not in the prototype (all five charts); the choice persists', async ({ page }) => {
  await page.goto('/guests/218')
  await expect(page.getByTestId('chart-cpu').locator('svg.recharts-surface')).toBeVisible()
  await page.getByRole('radio', { name: '24 h' }).click()
  // UI-02: pressure is a one-line status; opened, it is the fifth chart
  await page.getByTestId('pressure-toggle').click()
  await expect(page.getByText('Not in prototype data')).toHaveCount(5)
  await page.reload()
  await expect(page.getByRole('radio', { name: '24 h' })).toHaveAttribute('aria-checked', 'true')
  await page.getByRole('radio', { name: '7 d' }).click()
  await page.getByTestId('pressure-toggle').click()
  await expect(page.getByText('Not in prototype data')).toHaveCount(5)
})

test('the prototype has no cluster to change: write controls are disabled and say why', async ({ page }) => {
  await page.goto('/guests/214')
  const reboot = await menuItem(page, 'power', 'power-reboot')
  await expect(reboot).toHaveAttribute('aria-disabled', 'true')
  await reboot.click({ force: true })
  await expect(page.getByTestId('inline-confirm')).toHaveCount(0)
  await expectReason(page, reboot, 'Prototype data: there is no cluster to change')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('task-tray')).toHaveCount(0)
  await (await menuItem(page, 'edit', 'edit-options')).click()
  await expect(page.getByTestId('options-edit')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await expect(panel(page)).toBeHidden()
  await expect(await menuItem(page, 'more', 'vm-delete')).toHaveAttribute('aria-disabled', 'true')
})

test('VM 218: memory and CPU health with the reason, and the pressure chart', async ({ page }) => {
  await page.goto('/guests/218')
  const mem = page.getByTestId('fact-mem-health')
  await expect(mem).toHaveAttribute('data-state', 'normal')
  await expect(page.getByTestId('fact-mem-health-state')).toHaveText('Normal')
  await expect(page.getByTestId('fact-mem-health-why')).toHaveText('Memory 91.2% used (65.7 GiB of 72.0 GiB). Normal: no memory pressure in the last hour. Linux uses spare RAM as cache, so high usage alone is fine.')
  await expect(page.getByTestId('fact-cpu-health')).toHaveAttribute('data-state', 'normal')
  await expect(page.getByTestId('fact-cpu-health-why')).toContainText('CPU 4.7% average over 15 min of 8 vCPU')
  await expect(page.getByTestId('fact-uptime')).toContainText('10 d 20 h')
  await page.getByTestId('pressure-toggle').click()  // UI-02: the one-line status opens into the chart
  const chart = page.getByTestId('chart-pressure')
  await expect(chart.locator('svg.recharts-surface').first()).toBeVisible()
  await expect(chart).toContainText('Pressure (share of time stalled, PSI some)')
  for (const s of ['CPU', 'Memory', 'IO']) await expect(chart.locator('.recharts-legend-item-text', { hasText: s })).toBeVisible()
  await expect(page.getByTestId('pressure-calm')).toHaveText('No stalls in the last hour: nothing waited for CPU, memory or IO.')
})

test('license1 shows its small IO stall peak on the pressure chart, and stays Normal', async ({ page }) => {
  await page.goto('/guests/291')
  await expect(page.getByTestId('pressure-peak')).toHaveText('Highest: 2.10% of time stalled in one minute.')
  await expect(page.getByTestId('fact-mem-health')).toHaveAttribute('data-state', 'normal')
})

