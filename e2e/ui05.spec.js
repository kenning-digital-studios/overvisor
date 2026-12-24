// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05: the node page's repositories as a table, against the mock API serving node1's live apt/repositories of
// (fixtures/acme-lab/apt-repositories-node1.json): seven configured entries, the mail1 warning on the
// mail1 row, the enterprise entries Off, Ceph Tentacle the only Ceph No-Subscription entry. No standard-repos list.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const D = '/etc/apt/sources.list.d/'

test.describe('live mock', () => {
  test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

  const open = async (page, broken = false) => {
    await page.goto('/__mock/session?role=viewer')
    if (broken) await page.request.get('/__mock/apt?case=broken')
    await page.goto('/nodes/node1')
    const sec = page.getByTestId('node-subscription')
    await expect(sec.getByTestId('repo-row')).toHaveCount(7)
    return sec
  }
  const cells = (rows, c) => rows.locator(`[data-cell="${c}"]`).allInnerTexts()
  const files = (rows) => rows.locator('[data-cell="file"] [aria-hidden="true"]').allInnerTexts() // on screen; the path is sr-only

  test('node1: one row per configured entry, in Proxmox order; the warning on its entry', async ({ page }) => {
    const sec = await open(page)
    await expect(sec.getByRole('heading', { level: 2 })).toHaveText('Subscription and repositories')
    await expect(sec.getByTestId('node-repos').locator('thead th')).toHaveText(['Origin', 'Types', 'URI', 'Suites', 'Components', 'Enabled', 'File', 'Warning'])
    const rows = sec.getByTestId('repo-row')
    // the basename on screen, the full path as the cell's accessible text
    expect(await files(rows)).toEqual(['debian.sources', 'debian.sources', 'example.list', 'pve-enterprise.sources', 'ceph.sources', 'pve-no-subscription.sources', 'ceph-no-sub.list'])
    expect(await cells(rows, 'origin')).toEqual(['Debian', 'Debian', 'Example stable', 'Proxmox', 'Proxmox', 'Proxmox', 'Proxmox'])
    expect(await cells(rows, 'types')).toEqual(Array(7).fill('deb'))
    expect(await cells(rows, 'enabled')).toEqual(['On', 'On', 'On', 'Off', 'Off', 'On', 'On'])
    expect(await cells(rows, 'suites')).toEqual(['trixie trixie-updates', 'trixie-security', 'stable', 'trixie', 'trixie', 'trixie', 'trixie'])
    expect(await cells(rows, 'components')).toEqual(['main contrib non-free-firmware', 'main contrib non-free-firmware', 'main', 'pve-enterprise', 'enterprise', 'pve-no-subscription', 'no-subscription'])
    const third = rows.nth(2)
    await expect(third.locator('[data-cell="uri"]')).toHaveText('https://packages.example.com/apt/')
    await expect(third.locator('[data-cell="warning"]')).toHaveText("Suites: use the name of the stable distribution instead of 'stable'!")
    await expect(third.locator('[data-cell="file"] .sr-only')).toHaveText(`${D}example.list`)
    await expect(third.getByRole('cell', { name: `${D}example.list` })).toHaveCount(1)
    expect(await cells(rows, 'warning')).toEqual(['', '', "Suites: use the name of the stable distribution instead of 'stable'!", '', '', '', ''])
    // amber, Proxmox's warning
    const color = await third.locator('[data-cell="warning"] div').evaluate((el) => getComputedStyle(el).color)
    expect(['rgb(146, 64, 14)', 'rgb(252, 211, 77)']).toContain(color) // amber-800 (light) / amber-300 (dark)
    // Ceph: the squid enterprise entry Off, tentacle no-subscription On; nothing else (standard-repos is not shown)
    const ceph = rows.filter({ hasText: 'ceph' })
    expect(await cells(ceph, 'uri')).toEqual(['https://enterprise.proxmox.com/debian/ceph-squid', 'http://download.proxmox.com/debian/ceph-tentacle'])
    expect(await cells(ceph, 'enabled')).toEqual(['Off', 'On'])
    await expect(rows.nth(3)).toHaveAttribute('data-enabled', '0')
    await expect(sec).not.toContainText('not configured')
    await expect(sec).not.toContainText('Umbrella')
    await expect(sec).not.toContainText('Ceph Squid No-Subscription')
    await expect(sec.getByTestId('repo-error')).toHaveCount(0)
    await expect(sec.getByTestId('repo-unmatched')).toHaveCount(0)
    // subscription rows stay
    await expect(sec.getByText('Subscription', { exact: true })).toBeVisible()
    await expect(sec.getByText('Next due')).toBeVisible()
    // no tooltips
    await third.locator('[data-cell="warning"]').hover()
    await third.locator('[data-cell="file"]').hover()
    await page.waitForTimeout(300)
    await expect(page.getByRole('tooltip')).toHaveCount(0)
    expect(await sec.locator('[title]').count()).toBe(0)
  })

  test('a file Proxmox could not parse and a warning for an unlisted entry: rows of their own', async ({ page }) => {
    const sec = await open(page, true)
    const err = sec.getByTestId('repo-error')
    await expect(err).toHaveCount(1)
    await expect(err.locator('[data-cell="file"] [aria-hidden="true"]')).toHaveText('broken.list')
    await expect(err.locator('[data-cell="warning"]')).toHaveText('malformed entry on line 1 - unable to parse line')
    const un = sec.getByTestId('repo-unmatched')
    await expect(un.locator('[data-cell="file"] [aria-hidden="true"]')).toHaveText('gone.list')
    await expect(un.locator('[data-cell="warning"]')).toHaveText('URIs: mock: warning for an entry that is not listed')
  })

  test('narrow screen: the table scrolls in its own region, the page does not', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    const sec = await open(page)
    const region = sec.locator('[data-scroll-region="x"]')
    expect(await region.evaluate((el) => el.scrollWidth > el.clientWidth)).toBe(true)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
  })
})

test.describe('example-data build', () => {
  test.use({ baseURL: `http://127.0.0.1:${Number(process.env.PW_PORT) || 4173}` })
  test('the example data have no apt/repositories: no table, no standard-repos list, nothing invented', async ({ page }) => {
    await page.goto('/nodes/node1')
    await expect(page.getByRole('heading', { level: 1, name: 'node1' })).toBeVisible()
    await expect(page.getByText('Node details, charts, disks and updates come from the API')).toBeVisible()
    await expect(page.getByTestId('node-subscription')).toHaveCount(0)
    await expect(page.getByTestId('node-repos')).toHaveCount(0)
    await expect(page.locator('body')).not.toContainText('not configured')
  })
})
