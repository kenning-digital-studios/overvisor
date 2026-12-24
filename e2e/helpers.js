// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared fixture: every test fails if the page asks for anything other than the local preview server.
// The console must make no network call to a real system; this proves it for every page we open.
import { test as base, expect } from '@playwright/test'

export const test = base.extend({
  page: async ({ page, baseURL }, use) => {
    const origin = new URL(baseURL).origin
    const foreign = []
    page.on('request', (req) => {
      const u = req.url()
      if (!u.startsWith(origin) && !u.startsWith('data:') && !u.startsWith('blob:')) foreign.push(u)
    })
    // Screenshots only (playwright.config.js): the page's clock is the example cluster's.
    const offset = Number(process.env.CLOCK_OFFSET_MS) || 0
    if (offset) {
      await page.addInitScript((ms) => {
        const Real = Date
        window.Date = class extends Real {
          constructor(...a) { if (a.length) super(...a); else super(Real.now() + ms) }
          static now() { return Real.now() + ms }
        }
      }, offset)
    }
    await use(page)
    expect(foreign, 'requests to hosts other than the local preview server').toEqual([])
  },
})
export { expect }

/** Column ids of the storage table header, in order. */
// Both wait for the table first: the page renders once the fleet data (including the lazy-loaded live example data) is in.
export async function headerIds(page) {
  const ths = page.locator('[data-testid=storage-table] thead th[data-col]')
  await ths.first().waitFor()
  return ths.evaluateAll((els) => els.map((t) => t.dataset.col))
}
export async function colWidth(page, id) {
  const th = page.locator(`[data-testid=storage-table] thead th[data-col="${id}"]`)
  await th.waitFor()
  return th.evaluate((el) => Math.round(el.getBoundingClientRect().width))
}

/** Drag a column's resize handle by dx pixels with a real pointer. */
export async function dragResize(page, id, dx) {
  const handle = page.getByTestId(`resize-${id}`)
  await handle.scrollIntoViewIfNeeded()
  const box = await handle.boundingBox()
  const x = box.x + box.width / 2
  const y = box.y + box.height / 2
  await page.mouse.move(x, y)
  await page.mouse.down()
  await page.mouse.move(x + dx / 2, y, { steps: 4 })
  await page.mouse.move(x + dx, y, { steps: 4 })
  await page.mouse.up()
}

/** Resolve once a tooltip is visible, polling every animation frame; fails if that takes longer than ms. */
export async function tooltipWithin(page, ms = 300) {
  await page.waitForFunction(() => {
    const t = document.querySelector('[role=tooltip]')
    return !!t && t.getBoundingClientRect().width > 0 && getComputedStyle(t).visibility !== 'hidden'
  }, null, { timeout: ms, polling: 'raf' })
  return page.getByRole('tooltip')
}

/** Start every page load in this test with the given stored theme choice ('dark' | 'light' | 'system'). */
export async function setTheme(page, choice) {
  await page.addInitScript((c) => { try { localStorage.setItem('pm:theme', c) } catch { /* ignore */ } }, choice)
}

// ---- UI-02: the VM page's actions live in menus (src/components/Menu.jsx) and one side panel ----

/**
 * Open a header menu of the VM page (power, edit, add, snapshots, backup, more; node, …) and return one of its items.
 * The menu button is data-testid="menu-<name>"; its list is "menu-<name>-menu".
 */
export async function menuItem(page, menu, item) {
  const list = page.getByTestId(`menu-${menu}-menu`)
  if (!(await list.isVisible())) await page.getByTestId(`menu-${menu}`).first().click()
  await expect(list).toBeVisible()
  // While the VM's configuration loads, its Edit Settings and Add hardware items are disabled with that reason: wait
  // for the load (a real disabled reason, a viewer's or a state's, stays and is what the test then checks).
  await expect(list.getByText('Loading the VM configuration…')).toHaveCount(0, { timeout: 10_000 })
  return list.getByTestId(item)
}

/** Open a row's ⋯ menu (data-testid=menuTestid inside `row`) and return one of its items. */
export async function rowMenuItem(page, row, menuTestid, item) {
  await row.getByTestId(menuTestid).click()
  const list = page.getByTestId(`${menuTestid}-menu`)
  await expect(list).toBeVisible()
  return list.getByTestId(item)
}

/** The side panel (a modal <dialog>): every Edit Settings, Add hardware, Snapshot, Backup and More item opens in it. */
export const panel = (page) => page.getByTestId('side-panel')

/** UI-02: a header action (Console, Migrate…): its button, or its More item when the bar has collapsed it. */
export async function headerAction(page, key) {
  await expect(page.getByTestId('vm-actions')).toBeVisible()
  const button = page.getByTestId('vm-actions').locator(`[data-action=${key}]`)
  if (await button.isVisible()) return button
  return menuItem(page, 'more', `more-${key}`)
}

/**
 * Menu items have no pop-up help. A disabled item's reason is a muted second line under
 * its label, and it is the item's aria-describedby. Checks both, and that hovering or focusing it opens no tooltip.
 */
export async function expectReason(page, item, text) {
  await expect(item.getByTestId('menu-item-reason')).toContainText(text)
  const desc = await item.evaluate((el) => (el.getAttribute('aria-describedby') ?? '').split(' ').map((id) => document.getElementById(id)?.textContent ?? '').join(' '))
  expect(desc).toContain(text)
  await item.hover()
  await item.focus()
  await page.waitForTimeout(400)
  await expect(page.getByRole('tooltip')).toHaveCount(0)
}
