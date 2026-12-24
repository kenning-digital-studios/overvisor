// SPDX-License-Identifier: AGPL-3.0-or-later
import { colWidth, dragResize, expect, headerIds, test } from './helpers'

const DEFAULT_ORDER = ['name', 'type', 'scope', 'nodeCount', 'content', 'used', 'total', 'usage', 'status']
const KEY = 'pm:storage:columns:v1'

test.use({ viewport: { width: 1280, height: 900 } })

test.beforeEach(async ({ page }) => {
  await page.goto('/storage')
  await expect(page.getByTestId('storage-table')).toBeVisible()
})

test('resize, reorder and hide survive a reload', async ({ page }) => {
  expect(await headerIds(page)).toEqual(DEFAULT_ORDER)
  const before = await colWidth(page, 'type')

  await dragResize(page, 'type', 120)
  await expect.poll(() => colWidth(page, 'type')).toBe(before + 120)

  await page.getByTestId('columns-button').click()
  await page.getByRole('button', { name: 'Move Usage earlier' }).click()
  await page.getByRole('button', { name: 'Move Usage earlier' }).click()
  await page.getByTestId('colmenu-total').getByRole('checkbox').uncheck()
  await page.keyboard.press('Escape')

  const expected = ['name', 'type', 'scope', 'nodeCount', 'content', 'usage', 'used', 'status']
  expect(await headerIds(page)).toEqual(expected)

  await page.reload()
  await expect(page.getByTestId('storage-table')).toBeVisible()
  expect(await headerIds(page)).toEqual(expected)
  expect(await colWidth(page, 'type')).toBe(before + 120)
  // A hidden column is never lost: it is named, and one click brings it back where it was.
  await expect(page.getByTestId('columns-button')).toHaveText(/1 hidden/)
  await page.getByTestId('show-total').click()
  expect(await headerIds(page)).toEqual(['name', 'type', 'scope', 'nodeCount', 'content', 'usage', 'used', 'total', 'status'])
})

test('drag to reorder in the columns menu persists', async ({ page }) => {
  await page.getByTestId('columns-button').click()
  await page.getByTestId('colmenu-status').dragTo(page.getByTestId('colmenu-type'))
  expect((await headerIds(page)).slice(0, 3)).toEqual(['name', 'status', 'type'])
  await page.reload()
  expect((await headerIds(page)).slice(0, 3)).toEqual(['name', 'status', 'type'])
})

test('keyboard resize works and is announced as a separator value', async ({ page }) => {
  const handle = page.getByRole('separator', { name: 'Resize Content column' })
  const before = Number(await handle.getAttribute('aria-valuenow'))
  await handle.focus()
  await page.keyboard.press('ArrowRight')
  await page.keyboard.press('ArrowRight')
  await expect(handle).toHaveAttribute('aria-valuenow', String(before + 32))
  await page.keyboard.press('Home')
  await expect(handle).toHaveAttribute('aria-valuenow', String(before))
})

test('after an oversized resize every column is still reachable by horizontal scroll', async ({ page }) => {
  await dragResize(page, 'content', 2400)
  await dragResize(page, 'name', 2400) // Name is clamped so it can never cover the table.
  const region = page.getByTestId('storage-scroll')
  const dims = await region.evaluate((el) => ({ sw: el.scrollWidth, cw: el.clientWidth }))
  expect(dims.sw).toBeGreaterThan(dims.cw)
  // The page itself does not scroll sideways; only the designated table region does.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)

  const ids = await headerIds(page)
  expect(ids).toEqual(DEFAULT_ORDER)
  const rbox = await region.boundingBox()
  for (const id of ids) {
    const th = page.locator(`[data-testid=storage-table] thead th[data-col="${id}"]`)
    await th.scrollIntoViewIfNeeded()
    const b = await th.boundingBox()
    // Some part of the header is inside the visible region, and not under the sticky Name column.
    const nameBox = await page.locator('thead th[data-col="name"]').boundingBox()
    const visibleLeft = id === 'name' ? rbox.x : Math.max(rbox.x, nameBox.x + nameBox.width - 1)
    expect(b.x + b.width, `${id} right edge`).toBeGreaterThan(visibleLeft)
    expect(b.x, `${id} left edge`).toBeLessThan(rbox.x + rbox.width)
  }
  // Scrolled to the far right: the Status column is fully visible and Name is still pinned at the left.
  await region.evaluate((el) => { el.scrollLeft = el.scrollWidth })
  const status = await page.locator('thead th[data-col="status"]').boundingBox()
  expect(status.x + status.width).toBeLessThanOrEqual(rbox.x + rbox.width + 1)
  const name = await page.locator('thead th[data-col="name"]').boundingBox()
  expect(Math.abs(name.x - rbox.x)).toBeLessThanOrEqual(2)
  expect(await colWidth(page, 'name')).toBe(480)
})

test('reset restores the defaults, and can be undone', async ({ page }) => {
  const widthsBefore = {}
  for (const id of DEFAULT_ORDER) widthsBefore[id] = await colWidth(page, id)
  await dragResize(page, 'scope', 90)
  await page.getByTestId('columns-button').click()
  await page.getByRole('button', { name: 'Move Status earlier' }).click()
  await page.getByTestId('colmenu-used').getByRole('checkbox').uncheck()
  await page.keyboard.press('Escape')
  const changed = await headerIds(page)
  expect(changed).not.toEqual(DEFAULT_ORDER)

  await page.getByTestId('reset-columns').click()
  expect(await headerIds(page)).toEqual(DEFAULT_ORDER)
  for (const id of DEFAULT_ORDER) expect(await colWidth(page, id)).toBe(widthsBefore[id])
  await page.reload()
  expect(await headerIds(page)).toEqual(DEFAULT_ORDER)
  const stored = await page.evaluate((k) => JSON.parse(localStorage.getItem(k)), KEY)
  expect(stored).toMatchObject({ version: 1, order: DEFAULT_ORDER, hidden: [] })

  // Undo brings back the layout that was reset.
  await page.getByTestId('columns-button').click()
  await page.getByTestId('colmenu-type').getByRole('checkbox').uncheck()
  await page.keyboard.press('Escape')
  await page.getByTestId('reset-columns').click()
  await page.getByRole('button', { name: 'Undo' }).click()
  expect(await headerIds(page)).not.toContain('type')
})

test('every column sorts; filters and expanded rows persist', async ({ page }) => {
  for (const id of DEFAULT_ORDER) {
    const th = page.locator(`thead th[data-col="${id}"]`)
    await th.getByRole('button').click()
    await expect(th).toHaveAttribute('aria-sort', id === 'name' ? 'descending' : 'ascending')
  }
  await page.locator('thead th[data-col="usage"]').getByRole('button').click() // asc
  await page.locator('thead th[data-col="usage"]').getByRole('button').click() // desc
  await expect(page.locator('thead th[data-col="usage"]')).toHaveAttribute('aria-sort', 'descending')
  const first = await page.locator('tbody[data-row]').first().getAttribute('data-row')
  expect(first).toBe('files-smb')

  await page.getByRole('combobox', { name: 'Scope' }).selectOption('local')
  await page.getByLabel('Filter storage').fill('lvm')
  await expect(page.locator('tbody[data-row]')).toHaveCount(2)
  await page.getByRole('button', { name: 'Show per-node breakdown for local-lvm' }).click()
  await expect(page.locator('[data-breakdown^="local-lvm:"]')).toHaveCount(5)
  await page.reload()
  await expect(page.locator('tbody[data-row]')).toHaveCount(2)
  await expect(page.getByLabel('Filter storage')).toHaveValue('lvm')
  await expect(page.locator('[data-breakdown^="local-lvm:"]')).toHaveCount(5)
  await expect(page.getByRole('button', { name: 'Hide per-node breakdown for local-lvm' })).toHaveAttribute('aria-expanded', 'true')
})

test('numbers are right-aligned binary units and the cluster is shown, not a connection node', async ({ page }) => {
  const row = page.locator('tbody[data-row="san-vm"] tr').first()
  await expect(row.locator('td[data-col="total"]')).toHaveText('24.0 TiB')
  await expect(row.locator('td[data-col="used"]')).toHaveCSS('text-align', 'right')
  await expect(row.locator('td[data-col="scope"]')).toContainText('cluster acme-lab')
  await expect(page.locator('tbody[data-row="scratch"] td[data-col="scope"]')).toContainText('node1 only')
  await page.getByRole('combobox', { name: 'Type' }).selectOption('pbs')
  await expect(page.locator('tbody[data-row]')).toHaveCount(3)
})
