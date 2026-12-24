// SPDX-License-Identifier: AGPL-3.0-or-later
import AxeBuilder from '@axe-core/playwright'
import { expect, expectReason, menuItem, setTheme, test } from './helpers'

test('guest list reaches the three detailed VMs', async ({ page }) => {
  // CLU-01: / is the Clusters page, or the cluster view with one cluster (tested in clu01.spec.js); the old /guests
  // goes to the default cluster's guest list.
  await page.goto('/guests')
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests$/)
  const table = page.getByTestId('guest-table')
  for (const name of ['shop1', 'crm1', 'render1']) await expect(table.getByRole('link', { name, exact: true })).toBeVisible()
  await table.getByRole('link', { name: 'render1', exact: true }).click()
  await expect(page).toHaveURL(/\/guests\/290$/)
})

test('Ctrl+K searches guests, nodes and storage by name, ID or tag', async ({ page }) => {
  await page.goto('/storage')
  await expect(page.getByRole('heading', { level: 1, name: 'Storage' })).toBeVisible()
  await page.keyboard.press('Control+k')
  const box = page.getByRole('combobox', { name: 'Search guests, nodes and storage' })
  await expect(box).toBeFocused()
  await box.fill('290')
  const results = page.getByRole('listbox', { name: 'Results' }).getByRole('option')
  await expect(results.first()).toContainText('render1')
  await box.fill('gpu')
  await expect(results).toHaveCount(1)
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/guests\/290$/)

  await page.keyboard.press('Control+k')
  await box.fill('scratch')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/storage\?q=scratch$/)
  await expect(page.locator('tbody[data-row]')).toHaveCount(1)

  await page.keyboard.press('Control+k')
  await box.fill('node5')
  await page.keyboard.press('Enter')
  // OPS-01: a node opens its own page (before, the guest list filtered to it)
  await expect(page).toHaveURL(/\/nodes\/node5$/)
})

test('product name is Overvisor; every stored key uses the pm: prefix', async ({ page }) => {
  await page.goto('/guests')
  await expect(page).toHaveTitle('Overvisor')
  await expect(page.getByRole('banner').getByRole('link').first()).toHaveText('Overvisor')
  await expect(page.locator('body')).not.toContainText(/fleet console|acme fleet/i)
  // Touch every persisted setting once: theme, grouping, storage columns/expanded rows, VM timeframe.
  await page.getByRole('radiogroup', { name: 'Theme' }).getByRole('radio', { name: 'Light' }).click()
  await page.locator('[data-group=node]').click()
  await page.goto('/storage')
  await page.getByRole('button', { name: 'Show per-node breakdown for local', exact: true }).click()
  await page.getByRole('button', { name: 'Reset columns' }).click()
  await page.goto('/guests/218')
  await page.getByRole('radio', { name: '24 h' }).click()
  await expect(page.getByRole('radio', { name: '24 h' })).toHaveAttribute('aria-checked', 'true')
  const keys = await page.evaluate(() => Object.keys(localStorage))
  expect(keys.length).toBeGreaterThanOrEqual(4)
  expect(keys.filter((k) => !k.startsWith('pm:'))).toEqual([])
})

test('CalVer build version in the footer', async ({ page }) => {
  await page.goto('/guests')
  await expect(page.getByTestId('build-version')).toHaveText(/^Overvisor \d{4}\.\d{2}\.\d{2}-[1-9]\d*$/)
})

test('focus rings are visible on keyboard focus', async ({ page }) => {
  await page.goto('/guests/218')
  // UI-02: Reboot is a Power menu item now; the header's power button (Shut down) is the keyboard-focus target
  const b = page.getByTestId('power-main')
  await b.focus()
  await page.keyboard.press('Shift+Tab')
  await page.keyboard.press('Tab')
  await expect(b).toBeFocused()
  const shadow = await b.evaluate((el) => getComputedStyle(el).boxShadow)
  expect(shadow).toMatch(/rgb/)
})

const axe = async (page) => {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  return r.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' | ')}`)
}

// Every screen, in both themes. The theme is set as a stored choice (dark is the default whatever the OS says).
for (const scheme of ['light', 'dark']) {
  test.describe(`WCAG 2.1 AA (axe) ${scheme}`, () => {
    test.beforeEach(async ({ page }) => setTheme(page, scheme))
    for (const path of ['/guests', '/guests?f=critical&sort=mem&dir=desc', '/storage', '/guests/218', '/guests/214', '/guests/290', '/guests/266', '/nope']) {
      test(path, async ({ page }) => {
        await page.goto(path)
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
        await expect(page.locator('html')).toHaveClass(scheme === 'dark' ? /dark/ : /^(?!.*dark)/)
        expect(await axe(page)).toEqual([])
      })
    }
    test('/guests grouped by node, templates open', async ({ page }) => {
      await page.goto('/guests')
      await page.locator('[data-group=node]').click()
      await page.getByTestId('templates-toggle').click()
      await expect(page.getByTestId('group-node1')).toBeVisible()
      expect(await axe(page)).toEqual([])
    })
    test('/guests Nothing needs attention', async ({ page }) => {
      await page.goto('/guests?f=attention')
      await expect(page.getByTestId('guests-calm')).toContainText('Nothing needs attention')
      expect(await axe(page)).toEqual([])
    })
    test('/guests node state pill tooltip', async ({ page }) => {
      await page.goto('/guests')
      await page.getByTestId('node-state-mem-node5').focus()
      await expect(page.getByRole('tooltip')).toBeVisible()
      expect(await axe(page)).toEqual([])
    })
    test('/guests empty state', async ({ page }) => {
      await page.goto('/guests?q=no-such-guest')
      await expect(page.getByTestId('guests-empty')).toBeVisible()
      expect(await axe(page)).toEqual([])
    })
    test('/storage with a breakdown open', async ({ page }) => {
      await page.goto('/storage')
      await page.getByRole('button', { name: 'Show per-node breakdown for local', exact: true }).click()
      expect(await axe(page)).toEqual([])
    })
    test('migrate dialog with a rule warning', async ({ page }) => {
      await page.goto('/guests/251')
      await page.getByRole('button', { name: 'Migrate' }).click()
      await page.getByRole('dialog').getByTestId('target-node5').click()
      await expect(page.getByTestId('placement-warning')).toBeVisible()
      expect(await axe(page)).toEqual([])
    })
    test('VM 290 blocked Migrate with its reason showing', async ({ page }) => {
      await page.goto('/guests/290')
      await page.getByRole('button', { name: 'Migrate' }).focus()
      await expect(page.getByTestId('vm-actions-why')).toContainText('Migrate: Bound')  // UI-03: shown, not hovered
      expect(await axe(page)).toEqual([])
    })
    test('write controls disabled in the prototype, with the reason', async ({ page }) => {
      await page.goto('/guests/218')
      // UI-02b: in the Power menu, the reason on the item's second line (no pop-up); axe runs with the menu open
      await expectReason(page, await menuItem(page, 'power', 'power-reboot'), 'Prototype data: there is no cluster to change')
      expect(await axe(page)).toEqual([])
    })
    test('search palette', async ({ page }) => {
      await page.goto('/guests')
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
      await page.keyboard.press('Control+k')
      await page.getByRole('combobox', { name: 'Search guests, nodes and storage' }).fill('node')
      expect(await axe(page)).toEqual([])
    })
    test('tooltip open', async ({ page }) => {
      await page.goto('/guests/218')
      await page.getByRole('button', { name: 'Shut down' }).focus()
      await expect(page.getByRole('tooltip')).toBeVisible()
      expect(await axe(page)).toEqual([])
    })
  })
}
