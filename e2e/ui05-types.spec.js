// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05, Types column: a deb and a deb-src line for the same URI are told apart. Mock API,
// node1's capture plus ?case=types (src.list: deb, deb-src for one URI; an entry with Types "deb deb-src").
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const open = async (page) => {
  await page.goto('/__mock/session?role=viewer')
  await page.request.get('/__mock/apt?case=types')
  await page.goto('/nodes/node1')
  const sec = page.getByTestId('node-subscription')
  await expect(sec.getByTestId('repo-row')).toHaveCount(10)
  return sec
}
const src = (sec) => sec.getByTestId('repo-row').filter({ has: sec.page().locator('[data-cell="file"] [aria-hidden="true"]', { hasText: /^src\.list$/ }) })

test('deb and deb-src for the same URI: two rows that differ in Types; several types as Proxmox gives them', async ({ page }) => {
  const sec = await open(page)
  await expect(sec.locator('thead th')).toHaveText(['Origin', 'Types', 'URI', 'Suites', 'Components', 'Enabled', 'File', 'Warning'])
  const rows = src(sec)
  await expect(rows).toHaveCount(3)
  await expect(rows.locator('[data-cell="types"]')).toHaveText(['deb', 'deb-src', 'deb deb-src'])
  await expect(rows.locator('[data-cell="uri"]')).toHaveText(Array(3).fill('http://deb.debian.org/debian/'))
  await expect(rows.locator('[data-cell="suites"]')).toHaveText(['trixie', 'trixie', 'trixie-backports'])
  // the example data's own seven rows: deb
  await expect(sec.getByTestId('repo-row').locator('[data-cell="types"]')).toHaveText([...Array(7).fill('deb'), 'deb', 'deb-src', 'deb deb-src'])
  expect(await sec.locator('[title], [role="tooltip"]').count()).toBe(0)
})

test('390 px: the page does not scroll sideways; the table does, the last column reachable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const sec = await open(page)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  const ok = await sec.locator('[data-scroll-region="x"]').evaluate((el) => {
    el.scrollLeft = el.scrollWidth
    const r = el.getBoundingClientRect()
    const th = [...el.querySelectorAll('th')].pop().getBoundingClientRect()
    return el.scrollWidth > el.clientWidth && th.right <= r.right + 1 && r.right <= window.innerWidth
  })
  expect(ok).toBe(true)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
})
