// SPDX-License-Identifier: AGPL-3.0-or-later
// Roles per cluster: who sees which cluster, and what the page still asks for and keeps after a role is gone (e2e/mock-access.mjs).
// SHOTS=<folder> also writes pictures there.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const access = (page, roles, global = false) => page.request.get(`/__mock/access?roles=${roles}${global ? '&global=1' : ''}`)
async function signIn(page, roles, { global = false } = {}) {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await page.goto('/__mock/clusters?set=three')
  if (roles != null) await access(page, roles, global)
}
const calls = async (page) => (await (await page.request.get('/__mock/calls')).json()).map((c) => c.path)
const about = (paths, cid) => paths.filter((p) => p.startsWith(`/api/v1/clusters/${cid}/`))
const role = (page) => page.getByTestId('whoami')
const NOT_FOUND = { level: 1, name: 'Page not found' }
const shot = async (page, name) => { if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true }) }

test('without roles per cluster nothing says a role but the header', async ({ page }) => {
  await signIn(page, null)
  await page.goto('/clusters')
  await expect(page.getByTestId('cluster-card')).toHaveCount(3)
  await expect(page.getByTestId('card-role')).toHaveCount(0)
  await expect(page.getByTestId('access')).toHaveCount(0)
  await expect(role(page)).toHaveAttribute('data-role', 'admin')
  await page.getByTestId('cluster-switcher').click()
  await expect(page.getByTestId('switcher-item').first()).not.toContainText('Admin')
})

test('viewer here and admin there: the buttons follow the cluster at once', async ({ page }) => {
  await signIn(page, 'acme-lab:viewer,lab2:admin')
  await page.goto('/c/acme-lab/guests/210')
  await expect(role(page)).toHaveAttribute('data-role', 'viewer')
  await page.getByTestId('menu-power').click()
  await expect(page.getByTestId('menu-power-menu').getByTestId('menu-item-reason').filter({ hasText: 'Needs admin on acme-lab' }).first()).toBeVisible()
  await page.keyboard.press('Escape')
  await page.goto('/c/acme-lab')
  await page.getByTestId('cluster-switcher').click()
  const items = page.getByTestId('switcher-item')
  await expect(items).toHaveCount(2)
  await expect(items.nth(0)).toHaveAccessibleName('acme-lab Viewer ✓')
  await expect(items.nth(1)).toHaveAccessibleName('lab2 Admin')
  await items.nth(1).click()
  await expect(role(page)).toHaveAttribute('data-role', 'admin')
  await expect(page.getByTestId('main')).not.toContainText('Needs admin on')
})

test('Clusters: a role on every card, no table and no cluster that is not seen', async ({ page }) => {
  await signIn(page, 'acme-lab:viewer,lab2:admin')
  await page.goto('/clusters')
  await expect(page.getByTestId('cluster-card')).toHaveCount(2)
  await expect(page.locator('[data-cluster=acme-lab]').getByTestId('card-role')).toHaveText('Viewer')
  await expect(page.locator('[data-cluster=lab2]').getByTestId('card-role')).toHaveText('Admin')
  await expect(page.getByTestId('access')).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText('edge')
  // no one role is true for both
  await expect(role(page)).toHaveText('Acme Admin')
  await shot(page, 'clusters-two-roles-dark')
})

test('Access: for an admin everywhere, the groups as the file has them', async ({ page }) => {
  await signIn(page, 'acme-lab:admin,lab2:admin,edge:admin', { global: true })
  await page.goto('/clusters')
  const t = page.getByRole('region', { name: 'Access' }).getByRole('table')
  await expect(t.getByRole('row')).toHaveText([
    'ClusterViewAdmin', 'acme-labAll who sign in—', 'lab2lab2-viewers00000000-0000-0000-0000-0000000000b7lab2-admins', 'edge—edge-admins',
  ])
  await expect(t.getByRole('button')).toHaveCount(0)
})

test('one cluster: it opens at once', async ({ page }) => {
  await signIn(page, 'lab2:viewer')
  await page.goto('/')
  await expect(page).toHaveURL(/\/c\/lab2$/)
  await expect(role(page)).toHaveAttribute('data-role', 'viewer')
  await expect(page.locator('body')).not.toContainText('acme-lab')
  await page.goto('/guests/201') // an old link: to the first cluster that this person sees
  await expect(page).toHaveURL(/\/c\/lab2\/guests\/201$/)
})

test('no cluster: the message says why, and no data is asked for', async ({ page }) => {
  await signIn(page, '')
  await page.goto('/')
  await expect(page.getByTestId('no-role')).toContainText('None of your groups has a role here.')
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('no-role')).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Main' })).toHaveCount(0)
})

for (const path of ['', '/guests/218', '/nodes/node2?tab=x', '/console/node2/218']) {
  test(`a kept link to a cluster without a role is as one to no cluster: ${path || '/'}`, async ({ page }) => {
    await signIn(page, 'lab2:admin')
    const seen = {}
    for (const cid of ['acme-lab', 'nowhere']) {
      await page.goto(`/c/${cid}${path}`)
      await expect(page.getByRole('heading', NOT_FOUND)).toBeVisible()
      await expect(page.locator('body')).not.toContainText(cid)
      if (!path.startsWith('/console')) await expect(role(page)).toBeVisible()
      seen[cid] = await page.locator('#root').innerText()
    }
    expect(seen['acme-lab']).toBe(seen.nowhere)
    await access(page, 'lab2:admin') // forgets the calls
    await page.waitForTimeout(2500)
    expect(about(await calls(page), 'nowhere')).toEqual([])
  })
}

test('the role is lost while the page is open: it goes, asks no more and keeps nothing', async ({ page }) => {
  await signIn(page, 'acme-lab:admin,lab2:viewer')
  await page.clock.install()
  await page.goto('/c/acme-lab/guests/218')
  await expect(page.getByTestId('vm-header')).toContainText('shop1')
  await page.evaluate(() => {
    localStorage.setItem('pm:fw-watch-going:acme-lab:v1', '{}')
    localStorage.setItem('pm:net-watch-closed:lab2:v1', 'x')
  })
  await access(page, 'lab2:viewer')
  await page.clock.fastForward(11_000)
  await expect(page.getByRole('heading', NOT_FOUND)).toBeVisible()
  await expect(page.locator('body')).not.toContainText('shop1')
  await expect(page.locator('body')).not.toContainText('acme-lab')
  expect(await page.evaluate(() => Object.keys(localStorage).filter((k) => k.includes('-watch-')))).toEqual(['pm:net-watch-closed:lab2:v1'])
  await access(page, 'lab2:viewer')
  await page.clock.runFor(6 * 60_000) // longer than between any two reads of the page
  await expect.poll(async () => (await calls(page)).length).toBeGreaterThan(5)
  expect(about(await calls(page), 'acme-lab')).toEqual([])
  // nor does the search have its guests
  await page.getByTestId('open-search').click()
  const box = page.getByRole('combobox', { name: 'Search guests, nodes and storage' })
  await box.fill('runner1')
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option').first()).toContainText('lab2')
  await box.fill('shop1')
  await expect(page.getByRole('listbox', { name: 'Results' }).getByRole('option')).toHaveText([/^Search ISO images/])  // the offer for any word, and no guest
})

test('another cluster is lost: its guests leave the list of all clusters', async ({ page }) => {
  await page.clock.install()
  await signIn(page, 'acme-lab:admin,lab2:viewer')
  await page.goto('/c/acme-lab/guests?scope=all')
  await expect(page.locator('tr[data-cluster=lab2]').first()).toBeVisible()
  await access(page, 'acme-lab:admin')
  await page.clock.fastForward(31_000) // the list is read every 30 s
  await expect(page.locator('tr[data-cluster=lab2]')).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText('lab2')
})

test('alerts that belong to nothing here: the panel says that they are not shown', async ({ page }) => {
  await signIn(page, 'acme-lab:viewer')
  await page.goto('/c/acme-lab')
  await page.getByTestId('alert-indicator').click()
  await expect(page.getByTestId('alerts-hidden')).toHaveText('Alerts that belong to no guest or node are not shown')
  await access(page, 'acme-lab:admin,lab2:admin,edge:admin', true)
  await page.reload()
  await page.getByTestId('alert-indicator').click()
  await expect(page.getByTestId('alert-panel')).toBeVisible()
  await expect(page.getByTestId('alerts-hidden')).toHaveCount(0)
})

test('a count of alerts is never said as if it were all, on the cards and in the cluster view', async ({ page }) => {
  await signIn(page, 'acme-lab:viewer,lab2:admin')
  await page.goto('/clusters')
  const figure = (cid) => page.locator(`[data-testid=cluster-card][data-cluster=${cid}]`).getByTestId('card-alerts')
  await expect(figure('lab2').locator('dd')).toHaveText(['Not all shown'])
  await expect(figure('acme-lab').locator('dd')).toHaveText(['1 firing', 'Not all shown'])
  await shot(page, 'clusters-alerts-hidden')
  await page.goto('/c/acme-lab')
  await expect(page.getByTestId('agg-alerts')).toContainText('Not all shown')
  await expect(page.getByTestId('alert-indicator')).toHaveAccessibleName(/, not all shown$/)
  await access(page, 'acme-lab:admin,lab2:admin,edge:admin', true)
  await page.goto('/clusters')
  await expect(figure('lab2').locator('dd')).toHaveText(['None'])
  await expect(figure('acme-lab').locator('dd')).toHaveText(['1 firing'])
})

test('Backups: the fixed texts are shown as they are', async ({ page }) => {
  await signIn(page, 'acme-lab:viewer')
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('copies-errors')).toContainText('Not everything could be read.')
  await expect(page.getByTestId('server-unread')).toHaveText('Backup server ZNo datastore of this cluster')
})

for (const [name, theme, width] of [['light', 'light', 1440], ['dark', 'dark', 1440], ['phone-light', 'light', 390], ['phone-dark', 'dark', 390]]) {
  test(`Clusters with Access: no sideways scrolling, readable, by keyboard (${name})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await setTheme(page, theme)
    await signIn(page, 'acme-lab:admin,lab2:admin,edge:admin', { global: true })
    await page.goto('/clusters')
    await expect(page.getByTestId('access')).toBeVisible()
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0)
    const axe = await new AxeBuilder({ page }).include('#main').withTags(['wcag2a', 'wcag2aa']).analyze()
    expect(axe.violations.map((v) => v.id)).toEqual([])
    await shot(page, `clusters-access-${name}`)
    await access(page, 'acme-lab:viewer,lab2:admin')
    await page.goto('/c/acme-lab')
    await expect(page.getByTestId('cluster-switcher')).toHaveAccessibleName(/^reachable/) // the list is there
    await page.getByTestId('cluster-switcher').focus()
    await page.keyboard.press('Enter')
    await expect(page.getByTestId('switcher-item').first()).toContainText('Viewer')
    await expect(page.getByTestId('cluster-view')).toBeVisible()
    await shot(page, `switcher-${name}`)
    await expect(page.getByTestId('switcher-item').first()).toBeFocused()
    await page.keyboard.press('ArrowDown')
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/c\/lab2$/)
    await page.goto('/c/nowhere')
    await expect(page.getByRole('heading', NOT_FOUND)).toBeVisible()
    await shot(page, `not-found-${name}`)
    await access(page, '')
    await page.goto('/')
    await expect(page.getByTestId('no-role')).toBeVisible()
    await shot(page, `no-role-${name}`)
  })
}
