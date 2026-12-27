// SPDX-License-Identifier: AGPL-3.0-or-later
// SCR-02: Guests page (summary, node strip, one merged list) and the dark-by-default theme switch.
import { expect, setTheme, test, tooltipWithin } from './helpers'

test.use({ viewport: { width: 1600, height: 1000 } })

const html = (page) => page.locator('html')
const listRows = (page) => page.locator('[data-testid=guest-table] tbody:not([data-group=templates]) tr[data-vmid]')
const allRows = (page) => page.locator('[data-testid=guest-table] tr[data-vmid]')
const row = (page, vmid) => page.locator(`[data-testid=guest-table] tr[data-vmid="${vmid}"]`)
const vmids = (loc) => loc.evaluateAll((trs) => trs.map((t) => Number(t.dataset.vmid)))
/** Poll until the rows (in order) are these VMIDs. */
const expectIds = (loc, ids, n) => expect.poll(async () => (n ? (await vmids(loc)).slice(0, n) : vmids(loc))).toEqual(ids)

test.describe('theme', () => {
  test('defaults to dark even when the OS prefers light', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' })
    await page.goto('/guests')
    await expect(html(page)).toHaveClass(/dark/)
    const sw = page.getByRole('radiogroup', { name: 'Theme' })
    await expect(sw.getByRole('radio', { name: 'Dark' })).toHaveAttribute('aria-checked', 'true')
    expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe('rgb(2, 6, 23)') // slate-950
  })

  test('a stored choice wins and persists across reloads', async ({ page }) => {
    await page.goto('/guests')
    const sw = page.getByRole('radiogroup', { name: 'Theme' })
    await sw.getByRole('radio', { name: 'Light' }).click()
    await expect(html(page)).not.toHaveClass(/dark/)
    expect(await page.evaluate(() => localStorage.getItem('pm:theme'))).toBe('light')
    await page.reload()
    await expect(html(page)).not.toHaveClass(/dark/)
    await expect(sw.getByRole('radio', { name: 'Light' })).toHaveAttribute('aria-checked', 'true')
  })

  test('System follows the OS setting', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'light' })
    await setTheme(page, 'system')
    await page.goto('/guests')
    await expect(html(page)).not.toHaveClass(/dark/)
    await page.emulateMedia({ colorScheme: 'dark' })
    await expect(html(page)).toHaveClass(/dark/)
  })

  test('keyboard: one tab stop, arrows choose, tooltip says Theme', async ({ page }) => {
    await page.goto('/guests')
    const sw = page.getByRole('radiogroup', { name: 'Theme' })
    const dark = sw.getByRole('radio', { name: 'Dark' })
    await dark.focus()
    await expect(await tooltipWithin(page)).toContainText('Theme: Dark')
    await page.keyboard.press('ArrowRight')
    await expect(sw.getByRole('radio', { name: 'Light' })).toBeFocused()
    await expect(html(page)).not.toHaveClass(/dark/)
    await page.keyboard.press('ArrowRight')
    await expect(sw.getByRole('radio', { name: 'System' })).toHaveAttribute('aria-checked', 'true')
    await page.keyboard.press('ArrowLeft')
    await page.keyboard.press('ArrowLeft')
    await expect(html(page)).toHaveClass(/dark/)
    expect(await sw.getByRole('radio').evaluateAll((els) => els.map((e) => e.tabIndex))).toEqual([0, -1, -1])
  })
})

test.describe('summary and nodes', () => {
  test('summary tiles count from the example data, each with a tooltip', async ({ page }) => {
    await page.goto('/guests')
    await expect(page.getByTestId('tile-running')).toContainText('26')
    await expect(page.getByTestId('tile-stopped')).toContainText('1')
    await expect(page.getByTestId('tile-templates')).toContainText('3')
    await expect(page.getByTestId('tile-ha')).toContainText('22')
    await expect(page.getByTestId('tile-quorum')).toContainText('Quorate')
    await expect(page.getByTestId('tile-quorum')).toContainText('5 of 5 nodes online')
    for (const t of ['running', 'stopped', 'templates', 'ha', 'cpu', 'mem', 'quorum']) {
      await page.getByTestId(`tile-${t}`).focus()
      const tip = await tooltipWithin(page)
      expect((await tip.innerText()).length).toBeGreaterThan(20)
    }
  })

  test('node1 shows the GPU and scratch markers, and no other node does', async ({ page }) => {
    await page.goto('/guests')
    const node1 = page.getByTestId('node-card-node1')
    await expect(node1.getByTestId('node-marker-gpu')).toHaveText('GPU')
    await expect(node1.getByTestId('node-marker-storage')).toHaveText('scratch')
    await node1.getByTestId('node-marker-gpu').focus()
    await expect(await tooltipWithin(page)).toContainText('render1 (290) uses hostpci0 0000:41:00')
    for (const n of ['node2', 'node3', 'node4', 'node5']) await expect(page.getByTestId(`node-card-${n}`).locator('[data-testid^=node-marker]')).toHaveCount(0)
  })

  test('clicking a node card filters to it, highlights it, and clicking again clears', async ({ page }) => {
    await page.goto('/guests')
    const btn = page.getByRole('button', { name: 'Filter guests to node1' })
    await btn.click()
    await expect(page).toHaveURL(/[?&]node=node1(&|$)/)
    await expect(btn).toHaveAttribute('aria-pressed', 'true')
    await expect(page.getByTestId('node-card-node1')).toHaveAttribute('data-active', 'true')
    await expect(page.getByTestId('node-card-node4')).not.toHaveAttribute('data-active', /.*/)
    await expect(page.locator('#guest-node')).toHaveValue('node1')
    await expectIds(listRows(page), [224, 251, 261, 265, 272, 290, 291, 312, 313, 315])
    await page.reload()
    await expect(listRows(page)).toHaveCount(10)
    await btn.click()
    await expect(page).not.toHaveURL(/node=/)
    await expect(btn).toHaveAttribute('aria-pressed', 'false')
    await expect(listRows(page)).toHaveCount(27)
  })
})

test.describe('list', () => {
  test('one merged list: 27 guests, then Templates (3) collapsed; all 30 when opened', async ({ page }) => {
    await page.goto('/guests')
    await expect(page.getByRole('heading', { name: 'Full detail in this prototype' })).toHaveCount(0)
    await expect(page.getByRole('table')).toHaveCount(1)
    await expect(listRows(page)).toHaveCount(27)
    const toggle = page.getByTestId('templates-toggle')
    await expect(toggle).toHaveText('Templates (3)')
    await expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await expect(allRows(page)).toHaveCount(27)
    await toggle.click()
    await expect(toggle).toHaveAttribute('aria-expanded', 'true')
    await expect(allRows(page)).toHaveCount(30)
    const ids = await vmids(allRows(page))
    expect(ids.slice(-3)).toEqual([314, 901, 902]) // templates last
    await expect(page.getByTestId('guest-count')).toHaveText('Showing 30 of 30')
  })

  test('full-detail badge on 218, 214 and 290 only, with its tooltip', async ({ page }) => {
    await page.goto('/guests')
    const badges = page.getByTestId('full-detail')
    await expect(badges).toHaveCount(3)
    const owners = await badges.evaluateAll((els) => els.map((e) => Number(e.closest('tr').dataset.vmid)))
    expect(owners.sort((a, b) => a - b)).toEqual([214, 218, 290])
    await expect(badges.first()).toHaveAccessibleName('Full detail in prototype data')
    await badges.first().hover()
    await expect(await tooltipWithin(page)).toContainText('Full detail in prototype data')
  })

  test('columns: status dot with text, OS from tags, HA state, compact uptime', async ({ page }) => {
    await page.goto('/guests')
    const erp1 = row(page, 210)
    await expect(erp1.getByTestId('status-dot')).toHaveAttribute('data-status', 'running')
    await expect(erp1.getByTestId('status-dot')).toContainText('Running')
    await expect(erp1.locator('svg[data-os]')).toHaveAttribute('data-os', 'windows')
    await expect(row(page, 271).locator('svg[data-os]')).toHaveAttribute('data-os', 'debian')
    await expect(row(page, 258).locator('svg[data-os]')).toHaveAttribute('data-os', 'other') // an appliance
    await expect(row(page, 218).locator('svg[data-os]')).toHaveAttribute('data-os', 'ubuntu')
    await expect(erp1).toContainText('started')
    await expect(erp1).toContainText('20 d 22 h') // uptime at 10:00 UTC
    await expect(row(page, 290)).toContainText('not managed')
  })

  test('health colours: every guest is Normal in the 10:00 example data, however full; templates are hatched', async ({ page }) => {
    await page.goto('/guests')
    const mem = (vmid) => row(page, vmid).getByTestId('mem-bar')
    const cpu = (vmid) => row(page, vmid).getByTestId('cpu-bar')
    await expect(listRows(page)).toHaveCount(27)
    const states = await page.locator('tbody[data-group=all] [data-testid=mem-bar], tbody[data-group=all] [data-testid=cpu-bar]').evaluateAll((els) => els.map((e) => e.dataset.state))
    expect(states).toHaveLength(52)
    expect([...new Set(states)]).toEqual(['normal'])
    // shop1 at 91.2 % used is still Normal: calm fill, number not coloured, and the tooltip says why.
    await expect(row(page, 218).getByTestId('mem-num')).toHaveText('91.2%')
    expect(await mem(218).locator('span').evaluate((el) => getComputedStyle(el).backgroundColor)).toBe('rgba(6, 182, 212, 0.8)') // cyan/80 (dark): telemetry
    await expect(mem(218)).toHaveAttribute('aria-valuetext', '91.2%, Normal')
    await mem(218).hover()
    await expect(await tooltipWithin(page)).toHaveText('Memory 91.2% used (65.7 GiB of 72.0 GiB). Normal: no memory pressure in the last hour. Linux uses spare RAM as cache, so high usage alone is fine.')
    await page.mouse.move(0, 0)
    // CPU shows the 15-minute average; jobs1's 41 % spike does not colour it.
    await cpu(242).hover()
    const tip = await tooltipWithin(page)
    await expect(tip).toContainText('CPU 3.1% average over 15 min of 4 vCPU (peak 41.0% in the last hour). Normal')
    await page.mouse.move(0, 0)
    // Templates are not in the live example data: no value, so no bar.
    await page.getByTestId('templates-toggle').click()
    await expect(row(page, 901).getByTestId('mem-bar')).toHaveCount(0)
    await expect(row(page, 901)).toContainText('—')
  })

  test('column headers explain colour, not thresholds', async ({ page }) => {
    await page.goto('/guests')
    await page.locator('th[data-col=mem]').getByRole('button').focus()
    const tip = await tooltipWithin(page)
    await expect(tip).toContainText('colour is health from pressure')
    await expect(tip).not.toContainText('75%')
  })

  test('critical rows have the accent; tags have semantic colours', async ({ page }) => {
    await page.goto('/guests')
    await expect(page.locator('tr[data-critical]')).toHaveCount(7)
    const shadow = await row(page, 210).locator('td').first().evaluate((el) => getComputedStyle(el).boxShadow)
    expect(shadow).toContain('inset')
    expect(await row(page, 227).locator('td').first().evaluate((el) => getComputedStyle(el).boxShadow)).toBe('none')
    const tone = (vmid, tag) => row(page, vmid).locator('[data-tone]', { hasText: new RegExp(`^${tag}$`) }).getAttribute('data-tone')
    expect(await tone(210, 'critical')).toBe('red')
    expect(await tone(245, 'mail')).toBe('amber')
    expect(await tone(227, 'prod')).toBe('green')
    expect(await tone(271, 'dev')).toBe('violet')
    expect(await tone(231, 'lab')).toBe('violet')
    expect(await tone(210, 'erp')).toBe('blue')
    expect(await tone(281, 'infra')).toBe('blue')
    expect(await tone(227, 'app')).toBe('neutral')
  })

  test('constraint badges: GPU passthrough on render1, keep-apart rules name the rule and partner', async ({ page }) => {
    await page.goto('/guests')
    const renderPin = row(page, 290).getByTestId('badge-pinned')
    await expect(renderPin).toHaveAccessibleName('GPU passthrough')
    await renderPin.focus()
    await expect(await tooltipWithin(page)).toContainText("Bound to this host's GPU (node1): hostpci0 0000:41:00")
    await expect(row(page, 291).getByTestId('badge-pinned')).toHaveAccessibleName('Pinned to its node')
    const apart = row(page, 251).getByTestId('badge-apart')
    await apart.focus()
    const tip = await tooltipWithin(page)
    await expect(tip).toContainText('web-apart')
    await expect(tip).toContainText('web2 (252, on node5)')
    const withApart = await vmids(page.locator('tr[data-vmid]:has([data-testid=badge-apart])'))
    expect(withApart.sort((a, b) => a - b)).toEqual([205, 224, 251, 252, 265, 266, 271, 272, 273])
  })

  test('quick filters combine, persist in the URL, and Running/Stopped exclude each other', async ({ page }) => {
    await page.goto('/guests')
    const chip = (name) => page.getByRole('group', { name: 'Quick filters' }).getByRole('button', { name, exact: true })
    await chip('Critical').click()
    await expect(page).toHaveURL(/f=critical/)
    await expectIds(listRows(page), [205, 210, 214, 245, 251, 252, 291])
    await chip('HA-managed').click()
    await expectIds(listRows(page), [205, 210, 214, 245, 251, 252])
    await page.reload()
    await expect(chip('Critical')).toHaveAttribute('aria-pressed', 'true')
    await expect(chip('HA-managed')).toHaveAttribute('aria-pressed', 'true')
    await expect(listRows(page)).toHaveCount(6)

    await page.goto('/guests')
    await chip('Running').click()
    await expect(listRows(page)).toHaveCount(26)
    await expect(page.getByTestId('templates-toggle')).toHaveCount(0)
    await chip('Stopped').click()
    await expect(chip('Running')).toHaveAttribute('aria-pressed', 'false')
    await expect(page).toHaveURL(/f=stopped$/)
    await expectIds(listRows(page), [313])
    await expect(page.getByTestId('templates-toggle')).toHaveText('Templates (3)')

    await page.goto('/guests?f=ha')
    await expect(listRows(page)).toHaveCount(22)
    await expect(row(page, 290)).toHaveCount(0)
  })

  test('empty state with Clear filters', async ({ page }) => {
    await page.goto('/guests?q=no-such-guest&node=node4&f=critical&sort=name')
    await expect(page.getByTestId('guests-empty')).toContainText('No guests match these filters.')
    await page.getByRole('button', { name: 'Clear filters' }).click()
    await expect(page).toHaveURL(/\/guests\?sort=name$/)
    await expect(listRows(page)).toHaveCount(27)
  })

  test('every column sorts, with aria-sort, and the sort is in the URL', async ({ page }) => {
    await page.goto('/guests')
    const th = (id) => page.locator(`[data-testid=guest-table] th[data-col="${id}"]`)
    await expect(th('vmid')).toHaveAttribute('aria-sort', 'ascending')
    for (const id of ['status', 'name', 'os', 'vmid', 'node', 'ha', 'uptime', 'cpu', 'mem', 'tags']) {
      await th(id).getByRole('button').click()
      if (id === 'vmid') await th(id).getByRole('button').click() // was already ascending
      await expect(th(id)).toHaveAttribute('aria-sort', id === 'vmid' ? 'descending' : 'ascending')
      await expect(page.locator('th[aria-sort]')).toHaveCount(1)
    }
    await th('mem').getByRole('button').click()
    await th('mem').getByRole('button').click()
    await expect(page).toHaveURL(/sort=mem&dir=desc/)
    await expectIds(listRows(page), [218, 214, 248], 3) // live memory: 91.2, 89.7, 88.3 %
    await page.reload()
    await expect(th('mem')).toHaveAttribute('aria-sort', 'descending')
    await th('name').getByRole('button').click()
    await expectIds(listRows(page), [311, 281, 261], 3) // assets1, build1, cache1
  })

  test('grouping by node shows subtotals and persists', async ({ page }) => {
    await page.goto('/guests')
    const layout = page.getByRole('radiogroup', { name: 'Layout' })
    await expect(layout.getByRole('radio', { name: 'Flat' })).toHaveAttribute('aria-checked', 'true')
    await layout.getByRole('radio', { name: 'By node' }).click()
    await expect(page.getByTestId('guest-table')).toHaveAttribute('data-layout', 'node')
    for (const [n, count, running = ''] of [['node1', 10, ', 9 running'], ['node2', 4], ['node3', 4], ['node4', 4], ['node5', 5]]) {
      const g = page.getByTestId(`group-${n}`)
      await expect(g.getByTestId('subtotal-guests')).toHaveText(`${count} guests${running}`)
      await expect(page.locator(`tbody[data-group="${n}"] tr[data-vmid]`)).toHaveCount(count)
    }
    await expect(page.getByTestId('group-node1').getByTestId('subtotal-cpu')).toContainText('of 32 vCPU')
    await expect(page.getByTestId('group-node1').getByTestId('subtotal-mem')).toContainText('Guest memory')
    await expect(page.getByTestId('group-node5').getByTestId('subtotal-node-mem')).toContainText('Watch')
    await expect(page.getByTestId('group-mem-node5')).toHaveAttribute('data-state', 'watch')
    await expect(page.getByTestId('group-mem-node2')).toHaveAttribute('data-state', 'normal')
    expect(await page.evaluate(() => localStorage.getItem('pm:guests:group:v1'))).toBe('"node"')
    await page.reload()
    await expect(layout.getByRole('radio', { name: 'By node' })).toHaveAttribute('aria-checked', 'true')
    await expect(page.locator('tbody[data-group]')).toHaveCount(6) // 5 nodes + templates
    await layout.getByRole('radio', { name: 'By node' }).focus()
    await page.keyboard.press('ArrowLeft')
    await expect(page.getByTestId('guest-table')).toHaveAttribute('data-layout', 'flat')
  })

  test('the whole row opens the guest; the name stays a real link', async ({ page }) => {
    await page.goto('/guests')
    await row(page, 214).locator('td').nth(4).click()
    await expect(page).toHaveURL(/\/guests\/214$/)
    await page.goBack()
    const link = row(page, 266).getByRole('link', { name: 'queue2' })
    await expect(link).toHaveAttribute('href', '/c/acme-lab/guests/266')  // CLU-01: the cluster's URL
    await link.focus()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/guests\/266$/)
  })

  test('bars animate on first load, and not with reduced motion', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto('/guests')
    const fill = row(page, 218).getByTestId('mem-bar').locator('span')
    expect(await fill.evaluate((el) => getComputedStyle(el).transitionProperty)).toBe('none')
    await page.emulateMedia({ reducedMotion: 'no-preference' })
    await page.reload()
    expect(await fill.evaluate((el) => getComputedStyle(el).transitionProperty)).toBe('width')
    await expect.poll(() => fill.evaluate((el) => el.style.width)).toMatch(/^91\.2/)
  })

  test('Needs attention: empty in this example data, with a calm, positive message', async ({ page }) => {
    await page.goto('/guests')
    const chip = page.getByRole('group', { name: 'Quick filters' }).getByRole('button', { name: 'Needs attention', exact: true })
    await chip.focus()
    await expect(await tooltipWithin(page)).toContainText('Watch or Act')
    await chip.click()
    await expect(page).toHaveURL(/f=attention/)
    const calm = page.getByTestId('guests-calm')
    await expect(calm).toContainText('Nothing needs attention')
    await expect(calm).toContainText('All 26 running guests are Normal for CPU and memory in the 10:00 UTC example data')
    await expect(page.getByTestId('guests-empty')).toHaveCount(0)
    await calm.getByRole('button', { name: 'Show all guests' }).click()
    await expect(page).not.toHaveURL(/f=/)
    await expect(listRows(page)).toHaveCount(27)
    // With another filter that already shows nothing, it is the ordinary empty state, not the calm one.
    await page.goto('/guests?f=attention&q=no-such-guest')
    await expect(page.getByTestId('guests-empty')).toBeVisible()
    await expect(page.getByTestId('guests-calm')).toHaveCount(0)
    // An old link with the removed 75 % chip is ignored.
    await page.goto('/guests?f=mem75')
    await expect(listRows(page)).toHaveCount(27)
  })
})

test.describe('node cards and cluster tiles', () => {
  test('node5 and node1 are Watch for memory with the reasons; the others Normal', async ({ page }) => {
    await page.goto('/guests')
    for (const n of ['node2', 'node3', 'node4']) {
      await expect(page.getByTestId(`node-mem-${n}`)).toHaveAttribute('data-state', 'normal')
      await expect(page.getByTestId(`node-state-mem-${n}`)).toHaveCount(0)
    }
    for (const n of ['node1', 'node2', 'node3', 'node4', 'node5']) await expect(page.getByTestId(`node-cpu-${n}`)).toHaveAttribute('data-state', 'normal')
    await expect(page.getByTestId('node-mem-node5')).toHaveAttribute('data-state', 'watch')
    await expect(page.getByTestId('node-mem-node1')).toHaveAttribute('data-state', 'watch')
    // Bar = (total - available) / total: node5 45.8 %, node1 82.5 %.
    await expect(page.getByTestId('node-card-node5')).toContainText('45.8%')
    await expect(page.getByTestId('node-card-node1')).toContainText('82.5%')

    const node5 = page.getByTestId('node-state-mem-node5')
    await expect(node5).toHaveText('Memory: Watch')
    await node5.focus()
    await expect(await tooltipWithin(page)).toContainText('Swap 6.5 GiB of 16.0 GiB in use, but 54% memory available and no memory pressure. Likely pages swapped out earlier and never needed back.')
    const node1 = page.getByTestId('node-state-mem-node1')
    await node1.focus()
    await expect(await tooltipWithin(page)).toContainText('Memory: Watch. Only 18% of memory available (22.4 GiB of 128.0 GiB), no memory pressure yet.')
    await page.getByTestId('node-mem-node1').hover()
    await expect(await tooltipWithin(page)).toContainText('Only 18% of memory available')
  })

  test('cluster tiles: CPU Normal, memory Watch naming the nodes', async ({ page }) => {
    await page.goto('/guests')
    await expect(page.getByTestId('tile-cpu-bar')).toHaveAttribute('data-state', 'normal')
    await expect(page.getByTestId('tile-mem-bar')).toHaveAttribute('data-state', 'watch')
    await page.getByTestId('tile-mem').focus()
    await expect(await tooltipWithin(page)).toContainText('Watch: node1: Watch, node5: Watch.')
    await expect(page.getByTestId('tile-mem')).toContainText('not available')
  })
})
