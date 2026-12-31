// SPDX-License-Identifier: AGPL-3.0-or-later
// "Needs attention" on the Clusters page: the pve build against the mock API (e2e/mock-att01.mjs has the lists). One session per test.
// ATT_SHOTS=<directory> also writes the pictures there.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })
const SHOTS = process.env.ATT_SHOTS
const PHONE = { width: 390, height: 844 }

async function open(page, name, { set = 'three', roles = null } = {}) {
  await page.goto('/__mock/session?role=admin')
  await page.goto(`/__mock/clusters?set=${set}`)
  if (roles) await page.goto(`/__mock/access?roles=${roles}`)
  await page.goto(`/__mock/attention?case=${name}`)
  await page.goto('/clusters')
  await expect(page.getByTestId('cluster-card').first()).toBeVisible()
}
const rows = (page) => page.getByTestId('attention-row')
const order = (page) => page.getByTestId('cluster-card').evaluateAll((els) => els.map((e) => e.dataset.cluster))
const shot = async (page, name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` }) }
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
const axe = async (page) => expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].html}`)).toEqual([])

test('the rows: state, cluster, what, where, since; the cards count and stand as the rows do', async ({ page }) => {
  await open(page, 'today')
  await expect(rows(page)).toHaveCount(3)
  const [edge, alert, backup] = [0, 1, 2].map((i) => rows(page).nth(i))
  await expect(edge.getByRole('cell')).toHaveText(['Act', 'edge', 'Unreachable: no endpoint answered', 'Cluster', '—'])
  await expect(alert.getByRole('cell')).toContainText(['Watch', 'acme-lab', 'ClusterNPlusOneNotMet', 'shop1 (218)', /\d\d:\d\d/])
  await expect(backup.getByRole('cell')).toContainText(['Watch', 'acme-lab', '2 guests have no recent backup', 'license1, render1', /\d\d:\d\d/])
  await expect(edge.getByRole('link')).toHaveCount(0) // there is no page to open
  expect(await order(page)).toEqual(['edge', 'acme-lab', 'lab2'])
  const card = (c) => page.locator(`[data-testid=cluster-card][data-cluster=${c}]`)
  await expect(card('edge').getByTestId('card-act')).toHaveText('1 Act')
  await expect(card('acme-lab').getByTestId('card-watch')).toHaveText('2 Watch')
  await expect(card('lab2').getByTestId('card-watch')).toHaveCount(0)
  await expect(page.getByTestId('clusters-sub')).toHaveText('3 clusters, 2 need attention · most attention needed first')
  await expect(page.getByTestId('attention-checked')).toContainText('Not checked: edge alerts, storage, backups, updates, jobs (no answer)')
  await expect(page.getByTestId('attention-checked')).toContainText('Off: lab2 alerts')
})

test('each row is one link, and the page behind it shows what the row counts', async ({ page }) => {
  const at = async (text, url, seen) => {
    await open(page, 'kinds')
    const row = rows(page).filter({ hasText: text })
    await expect(row.getByRole('link')).toHaveCount(1)
    const box = await row.boundingBox()
    await page.mouse.click(box.x + box.width - 8, box.y + box.height / 2) // the far end of the row
    await expect(page).toHaveURL(url)
    await seen()
  }
  const guests = page.getByTestId('backups-guest')
  const ids = () => guests.evaluateAll((els) => els.map((e) => e.dataset.vmid).sort())
  await at('Node offline', /\/c\/acme-lab\/nodes\/node3$/, () => expect(page.getByRole('heading', { level: 1 })).toContainText('node3'))
  await at('Storage 93 %', /\/storage\?name=san-vm$/, () => expect(page.getByRole('status').filter({ hasText: /Showing 1 of/ })).toBeVisible())
  await at('ClusterNPlusOneNotMet', /\/guests\/218$/, () => expect(page.getByRole('heading', { level: 1 })).toContainText('shop1'))
  await at('Packages wait', /\/nodes\?view=updates$/, () => expect(page.getByTestId('nodes-view-updates')).toHaveAttribute('aria-selected', 'true'))
  await at('Reboot pending', /\/c\/lab2\/nodes\?view=updates$/, () => expect(page.getByTestId('nodes-view-updates')).toHaveAttribute('aria-selected', 'true'))
  await at('failed its verification', /\/backups\?show=unverified$/, async () => { await expect(guests).toHaveCount(1); expect(await ids()).toEqual(['236']) })
  await at('no recent backup', /\/backups\?show=late$/, async () => { await expect(guests).toHaveCount(2); expect(await ids()).toEqual(['290', '291']) })
  await page.getByRole('button', { name: 'Late or never backed up, remove this filter' }).click()
  await expect(page).toHaveURL(/\/backups$/)
  await expect.poll(() => guests.count()).toBeGreaterThan(2)
})

test('nothing: green only when all was read', async ({ page }) => {
  await open(page, 'none', { set: 'two' })
  const none = page.getByTestId('attention-none')
  await expect(none).toHaveText('Nothing needs attention')
  await expect(none).toHaveAttribute('data-fine', 'true')
  await expect(page.getByTestId('attention-checked')).toContainText(/^Checked .* · Off: lab2 alerts$/)
  await expect(page.getByTestId('clusters-sub')).toHaveText('2 clusters · most attention needed first')
  await shot(page, 'nothing')
  await axe(page)
  await open(page, 'none') // edge is unreachable on its card, and the list does not name it
  await expect(none).toHaveText('Nothing found; not checked: edge cluster (Unreachable: no endpoint answered)')
  await expect(none).toHaveAttribute('data-fine', 'false')
  await open(page, 'old', { set: 'two' })
  await expect(none).toContainText('Nothing found; old: lab2 updates (as of ')
  await open(page, 'unchecked', { set: 'two' })
  await expect(none).toHaveText('Nothing found; not checked: lab2 backups (no answer)')
  await shot(page, 'not-checked')
  await axe(page)
})

for (const [name, why] of [['older', 'Not found'], ['failed', 'Proxmox answered with an error'], ['garbled', 'Unexpected answer from overvisor-api']]) {
  test(`the list cannot be read (${name}): it says so, and the cards work as before`, async ({ page }) => {
    await open(page, name)
    await expect(page.getByTestId('attention-unread')).toContainText(`The list could not be read: ${why}`)
    await expect(page.getByTestId('attention-none')).toHaveCount(0)
    expect(await order(page)).toEqual(['edge', 'acme-lab', 'lab2'])
    await expect(page.getByTestId('card-act')).toHaveCount(0)
    await expect(page.getByTestId('clusters-sub')).toHaveText('3 clusters, 1 needs attention · most attention needed first')
    await page.locator('[data-testid=cluster-card][data-cluster=lab2]').getByRole('link').click()
    await expect(page).toHaveURL(/\/c\/lab2$/)
  })
}

test('a refresh that fails keeps the rows and says so, and green is gone', async ({ page }) => {
  await open(page, 'none', { set: 'two' })
  await page.request.get('/__mock/attention?case=failed')
  await page.getByTestId('clusters-refresh').click()
  await expect(page.getByTestId('attention-failed')).toBeVisible()
  await expect(page.getByTestId('attention-none')).toHaveAttribute('data-fine', 'false')
})

test('a slow list does not keep the cards: one row says that it is on its way', async ({ page }) => {
  await open(page, 'slow')
  await expect(page.getByTestId('attention-checking')).toHaveText('Checking…')
  await expect(page.getByTestId('clusters-refresh')).toBeVisible()
  await expect(page.getByTestId('attention').locator('[class*=emerald]')).toHaveCount(0)
  await page.mouse.move(0, 0)
  await shot(page, 'first-load')
  await axe(page)
  await expect(page.getByTestId('attention-none')).toHaveCount(0)
  await expect(rows(page)).toHaveCount(3)
})

/** The list comes only when the returned function is called; `edit` changes the answer. */
async function hold(page, edit = (body) => body) {
  let go
  const wait = new Promise((r) => { go = r })
  await page.route('**/api/v1/attention', async (route) => {
    const res = await route.fetch()
    const body = edit(await res.json())
    await wait
    await route.fulfill({ json: body })
  })
  return go
}

// Without a list the order is edge, acme-lab, lab2; this one puts lab2 first
const lab2First = (body) => ({ ...body, data: { ...body.data, items: [{ ...body.data.items.at(-1), cluster: 'lab2', level: 'act', to: '/c/lab2' }] } })
for (const by of ['pointer', 'focus']) {
  test(`the first list does not move the cards under the ${by}`, async ({ page }) => {
    const go = await hold(page, lab2First)
    await open(page, 'today')
    const link = page.locator('[data-testid=cluster-card][data-cluster=acme-lab]').getByRole('link')
    if (by === 'pointer') await link.hover()
    else await link.focus()
    go()
    await expect(rows(page)).toHaveCount(1)
    expect(await order(page)).toEqual(['edge', 'acme-lab', 'lab2'])
    if (by === 'pointer') await page.mouse.move(0, 0)
    else {
      await expect(link).toBeFocused()
      await page.keyboard.press('Tab') // to the next card: they still stand
      await expect(page.locator('[data-testid=cluster-card][data-cluster=lab2]').getByRole('link')).toBeFocused()
      expect(await order(page)).toEqual(['edge', 'acme-lab', 'lab2'])
      await page.getByTestId('clusters-refresh').focus()
    }
    await expect.poll(() => order(page)).toEqual(['lab2', 'edge', 'acme-lab'])
  })
}

test('coming back shows the last list at once, with its own time; one of more than a minute ago is not green', async ({ page }) => {
  await page.clock.install()
  await open(page, 'none', { set: 'two' })
  const none = page.getByTestId('attention-none')
  await expect(none).toHaveAttribute('data-fine', 'true')
  const said = await page.getByTestId('attention-checked').textContent()
  const go = await hold(page)
  const awayAndBack = async (ms) => {
    await page.locator('[data-testid=cluster-card][data-cluster=lab2]').getByRole('link').click()
    await expect(page.getByTestId('cluster-card')).toHaveCount(0)
    await page.clock.fastForward(ms)
    await page.goBack()
    await expect(page.getByTestId('attention-checked')).toHaveText(said)
  }
  await awayAndBack(1000)
  await expect(none).toHaveAttribute('data-fine', 'true')
  await awayAndBack(120_000)
  await expect(none).toHaveAttribute('data-fine', 'false')
  go()
  await expect(none).toHaveAttribute('data-fine', 'true')
})

test('a cluster without a card: never green, no name, and the list of clusters is read again once', async ({ page }) => {
  let reads = 0
  page.on('request', (r) => { if (new URL(r.url()).pathname === '/api/v1/clusters') reads += 1 })
  const go = await hold(page, (body) => ({ ...body, data: { ...body.data, checked: [...body.data.checked, { cluster: 'lab9', source: 'cluster', state: 'ok', at: body.fetched_at, why: null }] } }))
  await open(page, 'none', { set: 'two' })
  await page.waitForTimeout(500)
  const before = reads
  go()
  const none = page.getByTestId('attention-none')
  await expect(none).toHaveText('Nothing found; the list of clusters is being read again')
  await expect(none).toHaveAttribute('data-fine', 'false')
  await expect(page.locator('main')).not.toContainText('lab9')
  await page.waitForTimeout(1500)
  expect(reads - before).toBe(1)
})

test('Storage: the exact name and node of a link, and the button that takes them off', async ({ page }) => {
  await open(page, 'today')
  const names = () => page.locator('[data-testid=storage-table] tbody[data-row]').evaluateAll((els) => els.map((e) => e.dataset.row))
  const only = page.getByTestId('storage-only')
  await page.goto('/c/acme-lab/storage?name=san-vm')
  await expect(only).toHaveText('san-vm')
  expect(await names()).toEqual(['san-vm'])
  await page.goto('/c/acme-lab/storage?name=san-v')
  await expect(only).toBeVisible()
  expect(await names()).toEqual([])
  await page.goto('/c/acme-lab/storage?name=local&node=node1&scope=local')
  await expect(only).toHaveText('local on node1')
  expect(await names()).toEqual(['local'])
  await shot(page, 'storage-filter')
  await axe(page)
  await page.getByRole('button', { name: 'local on node1, remove this filter' }).click()
  await expect(page).toHaveURL(/\/storage\?scope=local$/)
  await expect.poll(async () => (await names()).length).toBeGreaterThan(1)
})

test('1, 9 and 200 rows: the first 8, then all; the number of those that are not sent is told', async ({ page }) => {
  await open(page, 'one')
  await expect(rows(page)).toHaveCount(1)
  await expect(page.getByTestId('attention-all')).toHaveCount(0)
  await open(page, 'nine')
  await expect(rows(page)).toHaveCount(8)
  await page.getByRole('button', { name: 'Show all 9' }).click()
  await expect(rows(page)).toHaveCount(9)
  await page.getByRole('button', { name: 'Show the first 8' }).click()
  await expect(rows(page)).toHaveCount(8)
  await open(page, 'many')
  await expect(page.getByTestId('attention-checked')).toContainText('200 of 312 listed')
  await page.getByRole('button', { name: 'Show all 200' }).click()
  await expect(rows(page)).toHaveCount(200)
})

test('hostile texts are only text, and a link that leaves the console is none', async ({ page }) => {
  await open(page, 'hostile')
  await expect(rows(page).nth(0)).toContainText('<img src=x onerror="window.hit=1"> gnp.exe')
  expect(await page.evaluate(() => [window.hit, document.querySelectorAll('[data-testid=attention] img').length])).toEqual([undefined, 0])
  await expect(rows(page).nth(1).getByRole('link')).toHaveCount(0)
  expect(await sideways(page)).toBeLessThanOrEqual(0)
  await page.setViewportSize(PHONE)
  expect(await sideways(page)).toBeLessThanOrEqual(0)
})

test('a person with a role on one cluster learns nothing of the others', async ({ page }) => {
  await open(page, 'kinds', { roles: 'lab2:viewer' })
  await expect(rows(page)).toHaveCount(1)
  await expect(page.getByTestId('attention')).toContainText('Alerts that belong to no guest or node are not shown')
  for (const name of ['acme-lab', 'edge']) await expect(page.locator('main')).not.toContainText(name)
  await open(page, 'none', { roles: 'lab2:viewer' })
  await expect(page.getByTestId('attention-none')).toHaveText('Nothing found; alerts that belong to no guest or node are not shown')
})

for (const scheme of ['light', 'dark']) {
  test(`all kinds, ${scheme}, wide and on a phone: WCAG 2.1 AA`, async ({ page }) => {
    await setTheme(page, scheme)
    await open(page, 'kinds')
    await expect(rows(page)).toHaveCount(8)
    await page.mouse.move(0, 0)
    await shot(page, scheme === 'light' ? 'rows' : 'dark')
    await axe(page)
    await page.setViewportSize(PHONE)
    await expect(page.locator('ul[data-testid=attention-rows]')).toBeVisible()
    expect(await sideways(page)).toBeLessThanOrEqual(0)
    if (scheme === 'light') await shot(page, 'phone')
    await axe(page)
    await rows(page).nth(1).getByRole('link').focus()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/nodes\/node3$/)
  })
}
