// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 review: accessibility and layout of the repositories table (live mock, node1 example + ?case=broken).
// Checks only.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const D = '/etc/apt/sources.list.d/'
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const open = async (page, scheme, broken = true) => {
  await page.goto('/__mock/session?role=viewer')
  await setTheme(page, scheme)
  if (broken) await page.request.get('/__mock/apt?case=broken')
  await page.goto('/nodes/node1')
  const sec = page.getByTestId('node-subscription')
  await expect(sec.getByTestId('repo-row')).toHaveCount(7)
  return sec
}

for (const scheme of ['light', 'dark']) {
  test(`axe WCAG 2.1 AA on the repositories section, ${scheme}, with error and unmatched rows`, async ({ page }) => {
    const sec = await open(page, scheme)
    await expect(sec.getByTestId('repo-error')).toHaveCount(1)
    const r = await new AxeBuilder({ page }).include('[data-testid="node-subscription"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
    expect(r.violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([])
  })
}

test('table semantics: one table, 8 column headers (Types added 15:01), each row 8 cells; every File cell is named by its full path', async ({ page }) => {
  const sec = await open(page, 'light')
  const t = sec.getByRole('table')
  await expect(t).toHaveCount(1)
  await expect(t.getByRole('columnheader')).toHaveText(['Origin', 'Types', 'URI', 'Suites', 'Components', 'Enabled', 'File', 'Warning'])
  const rows = t.getByRole('row')
  await expect(rows).toHaveCount(1 + 7 + 1 + 1)
  for (let i = 1; i < 10; i++) await expect(rows.nth(i).getByRole('cell')).toHaveCount(8)  // Types column (15:01)
  const paths = ['debian.sources', 'debian.sources', 'example.list', 'pve-enterprise.sources', 'ceph.sources',
    'pve-no-subscription.sources', 'ceph-no-sub.list', 'gone.list', 'broken.list'].map((f) => D + f)
  for (let i = 0; i < paths.length; i++) {
    const name = await rows.nth(i + 1).locator('[data-cell="file"]').evaluate((el) => el.textContent)
    expect(name).toContain(paths[i])
    // UI-05 fix L2: the unmatched warning's row (gone.list) names Proxmox's index after the path
    const cellName = paths[i].endsWith('gone.list') ? `${paths[i]} index 3` : paths[i]
    await expect(rows.nth(i + 1).getByRole('cell', { name: cellName, exact: true })).toHaveCount(1)
  }
})

test('Off rows: muted, still in the table, text readable in both themes', async ({ page }) => {
  for (const scheme of ['light', 'dark']) {
    const sec = await open(page, scheme, false)
    const off = sec.locator('[data-testid="repo-row"][data-enabled="0"]')
    await expect(off).toHaveCount(2)
    const on = sec.locator('[data-testid="repo-row"][data-enabled="1"]').first()
    const c = async (l) => l.evaluate((el) => getComputedStyle(el).color)
    expect(await c(off.first())).not.toBe(await c(on))
  }
})

test('390 px, dark: the page does not scroll sideways; the table region does; every column reachable', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const sec = await open(page, 'dark')
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  const region = sec.locator('[data-scroll-region="x"]')
  const inside = await region.evaluate((el) => {
    el.scrollLeft = el.scrollWidth
    const r = el.getBoundingClientRect()
    const th = [...el.querySelectorAll('th')].pop().getBoundingClientRect()
    return th.left >= r.left - 1 && th.right <= r.right + 1 && r.right <= window.innerWidth
  })
  expect(inside).toBe(true)
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
})

test('no explanation text, no tooltips: the section text is the subscription rows, the headers and the cells', async ({ page }) => {
  const sec = await open(page, 'light')
  expect(await sec.locator('[title], [role="tooltip"], [data-tooltip]').count()).toBe(0)
  const extra = await sec.evaluate((s) => [...s.querySelectorAll('p, small, figcaption, caption')].map((e) => e.textContent))
  expect(extra).toEqual([])
})
