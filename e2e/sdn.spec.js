// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: Network, SDN. The prototype build shows acme-lab; the pve build gets the API's recorded answers from the mock
// (/__mock/sdn?case=…, fixtures/clu-01-synthetic/sdn-cases.json).
import AxeBuilder from '@axe-core/playwright'
import { readFileSync } from 'node:fs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const load = (name) => JSON.parse(readFileSync(new URL(`../fixtures/clu-01-synthetic/sdn-${name}.json`, import.meta.url), 'utf8'))
const CASES = load('cases')
const URL_ = '/c/acme-lab/network/sdn'
const row = (page, kind, name) => page.locator(`[data-testid=sdn-${kind}][data-name="${name}"]`)
const cell = (r, name) => r.locator(`[data-cell="${name}"]`)
const panel = (page) => page.getByTestId('sdn-panel')
const openRow = (page, kind, name) => row(page, kind, name).getByTestId(`sdn-open-${kind}`).click()
/** A button changes colour in 150 ms: look at what stays, not at a colour on the way. */
const settled = (page) => page.evaluate(() => Promise.all(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => null))))
const noAxe = async (page) => {
  await settled(page)
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
/** Cells whose content is wider than they are. */
const spills = (page) => page.evaluate(() => [...document.querySelectorAll('[data-testid=sdn-tab] [data-cell]')].filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => `${el.closest('[data-name]').dataset.name} ${el.dataset.cell}`))

test.use({ viewport: { width: 1440, height: 1000 } })

test.describe('acme-lab, the example data', () => {
  test('the way in, the columns, and every zone and VNet', async ({ page }) => {
    await page.goto('/c/acme-lab/network')
    await page.getByTestId('network-tabs').getByRole('link', { name: 'SDN' }).focus()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/c\/acme-lab\/network\/sdn$/)
    await expect(page.getByTestId('sdn-zones').getByRole('columnheader')).toHaveText(['Zone', 'Type', 'State', 'Nodes', 'Bridge or peers', 'VNets', 'Pending'])
    await expect(page.getByTestId('sdn-vnets').getByRole('columnheader')).toHaveText(['VNet', 'Zone', 'Tag', 'Subnets', 'Guests', 'State', 'Pending'])
    await expect(page.getByTestId('sdn-zone').getByRole('rowheader')).toHaveText(['dmz', 'internal', 'lab', 'office', 'tunnel'])
    await expect(page.getByTestId('sdn-vnet').getByTestId('sdn-open-vnet')).toHaveText(['apps', 'bench', 'print', 'staff', 'visitor', 'voice'])
  })

  test('at once: what is broken, and why', async ({ page }) => {
    await page.goto(URL_)
    await expect(cell(row(page, 'zone', 'lab'), 'State')).toHaveText('Errormissing vmbr7 on node4')
    await expect(cell(row(page, 'zone', 'lab'), 'State').getByTestId('fw-chip')).toHaveAttribute('data-tone', 'bad')
    await expect(cell(row(page, 'vnet', 'bench'), 'State')).toHaveText('Errormissing vmbr7 on node4')
    await expect(cell(row(page, 'zone', 'internal'), 'State')).toHaveText('OKnode5 is offline')
    await expect(cell(row(page, 'zone', 'tunnel'), 'State')).toHaveText('Not running')
    expect(await page.locator('[data-testid=sdn-tab] [data-tone=bad]').count()).toBe(2)
  })

  test('at once: what waits, and never as if it ran', async ({ page }) => {
    await page.goto(URL_)
    await expect(page.getByTestId('sdn-waiting')).toHaveText('7 objects, not applied2 zones, 3 VNets, 1 subnet, 1 controllerApplied only from Proxmox.Applied with it: the staged network of node3; not known: node5Dry run')
    await expect(page.getByTestId('sdn-staged-nodes').getByRole('link')).toHaveAttribute('href', '/c/acme-lab/network/nodes?node=node3')
    const nodes = cell(row(page, 'zone', 'dmz'), 'Nodes')
    await expect(nodes.locator('[data-side=now]')).toHaveText('node3')
    await expect(nodes.locator('[data-side=staged]')).toHaveText('staged: all nodes')
    await expect(cell(row(page, 'zone', 'dmz'), 'Pending')).toHaveText('Changed, not appliedNodes')
    await expect(cell(row(page, 'zone', 'office'), 'VNets')).toHaveText('2staged: 3')
    await expect(cell(row(page, 'vnet', 'voice'), 'Tag')).toHaveText('20staged: 21')
    await expect(cell(row(page, 'vnet', 'visitor'), 'Pending')).toHaveText('Deleted, not applied')
    await expect(cell(row(page, 'vnet', 'apps'), 'Subnets')).toHaveText('10.20.50.0/24staged: 10.20.51.0/24')
    await expect(cell(row(page, 'vnet', 'apps'), 'Pending')).toHaveText('1 subnet, not applied')
    for (const [kind, name] of [['zone', 'tunnel'], ['vnet', 'print']]) {
      await expect(cell(row(page, kind, name), 'Pending')).toHaveText('New, not applied')
      await expect(row(page, kind, name).locator('[data-side=now]')).toHaveCount(0)
    }
    await expect(cell(row(page, 'vnet', 'staff'), 'Pending')).toHaveText('—')
    await expect(row(page, 'vnet', 'staff').locator('[data-side=staged]')).toHaveCount(0)
  })

  test('guests are links, in the table and in the panel', async ({ page }) => {
    await page.goto(URL_)
    await expect(cell(row(page, 'vnet', 'staff'), 'Guests').getByRole('link')).toHaveText(['shop1', 'mail1'])
    await expect(cell(row(page, 'vnet', 'apps'), 'Guests').getByTestId('sdn-guests-unsure')).toHaveText('not all guests read')  // node5 is offline
    await expect(cell(row(page, 'vnet', 'staff'), 'Guests').getByTestId('sdn-guests-unsure')).toHaveText('not all guests read')  // also where its zone does not run
    await openRow(page, 'vnet', 'visitor')
    await panel(page).getByTestId('sdn-panel-guests').getByRole('link', { name: 'demo1' }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/231$/)
  })

  test('a zone in the side panel, with the keyboard, and on to a VNet', async ({ page }) => {
    await page.goto(URL_)
    const button = row(page, 'zone', 'office').getByTestId('sdn-open-zone')
    await button.focus()
    await page.keyboard.press('Enter')
    await expect(panel(page).getByTestId('panel-title')).toHaveText('office')
    await expect(panel(page).getByRole('region', { name: 'Settings' }).locator('dt')).toHaveText(['Type', 'State', 'Bridge', 'Nodes', 'IPAM'])
    await expect(panel(page).getByTestId('sdn-panel-nodes').getByRole('listitem')).toHaveText(['node1OK', 'node2OK'])
    await expect(panel(page).getByTestId('sdn-panel-vnets').getByRole('listitem')).toHaveText(['printNew, not applied', 'staff', 'voiceChanged, not appliedAlias, Tag'])
    await noAxe(page)
    await panel(page).getByRole('button', { name: 'VNet voice: details' }).click()
    await expect(panel(page).getByTestId('panel-title')).toHaveText('voice')
    await expect(panel(page).locator('[data-field=alias]')).toHaveText('Phonesstaged: not set')
    await expect(panel(page).locator('[data-field=tag]')).toHaveText('20staged: 21')
    await expect.poll(() => page.evaluate(() => document.querySelector('[data-testid=sdn-panel]').contains(document.activeElement))).toBe(true)
    await page.keyboard.press('Escape')
    await expect(panel(page)).toBeHidden()
    await expect(button).toBeFocused()
  })

  test('the subnets in the side panel', async ({ page }) => {
    await page.goto(URL_)
    await openRow(page, 'vnet', 'apps')
    const subnets = panel(page).getByTestId('sdn-subnet')
    await expect(subnets.nth(0)).toHaveText('10.20.50.0/24Gateway10.20.50.1SNATyesDHCP range10.20.50.100-10.20.50.199')
    await expect(subnets.nth(1)).toHaveText('staged: 10.20.51.0/24New, not appliedGatewaystaged: 10.20.51.1')
    await noAxe(page)
  })

  test('the dry run: nothing is read until a node is chosen', async ({ page }) => {
    await page.goto(URL_)
    await page.getByTestId('sdn-dry-run').click()
    await expect(panel(page)).toContainText('Applied only from Proxmox.')
    await expect(panel(page).getByTestId('sdn-dry')).toHaveCount(0)
    await panel(page).getByRole('button', { name: 'node2' }).click()
    const lines = panel(page).getByTestId('sdn-dry-interfaces').locator('code > span')
    await expect(lines.first()).toBeVisible()
    expect(await lines.evaluateAll((all) => all.map((e) => e.textContent.trimEnd()))).toEqual(load('acme-lab').dry_run.node2.interfaces.replace(/\n$/, '').split('\n').map((l) => l.trimEnd()))
    await expect(panel(page).getByRole('button', { name: 'node2' })).toHaveAttribute('aria-pressed', 'true')
    await expect(panel(page).getByRole('button', { name: 'node2' })).toHaveCSS('background-color', 'rgb(37, 99, 235)')  // also under the mouse
    await expect(panel(page).getByRole('button', { name: 'node2' })).toHaveCSS('color', 'rgb(255, 255, 255)')
    await noAxe(page)
    await panel(page).getByRole('button', { name: 'node4' }).click()
    await expect(panel(page).getByTestId('sdn-dry-interfaces')).toHaveText('InterfacesNo difference in interfaces.d/sdn.')
    await expect(panel(page).getByTestId('sdn-dry-staged')).toHaveCount(0)
    await page.keyboard.press('Escape')
    await expect(panel(page)).toBeHidden()  // without a question about changes
  })

  test('nothing here can change anything', async ({ page }) => {
    await page.goto(URL_)
    await expect(page.getByTestId('sdn-zones')).toBeVisible()
    const names = await page.getByTestId('sdn-tab').getByRole('button').evaluateAll((all) => all.map((b) => b.getAttribute('aria-label') ?? b.textContent))
    expect(names).toHaveLength(5 + 6 + 1)
    for (const n of names) expect(n).toMatch(/: details$|^Dry run$/)
    await expect(page.getByTestId('sdn-tab').locator('input, textarea, form, [title]')).toHaveCount(0)
  })

  test('Ctrl K finds it', async ({ page }) => {
    await page.goto('/c/acme-lab/guests')
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
    await page.keyboard.press('Control+k')
    await page.getByRole('combobox', { name: /^Search/ }).fill('vnets')
    await page.getByRole('option', { name: /^SDN/ }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/network\/sdn$/)
  })

  test('on a phone one card per row, with the same facts', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(URL_)
    await expect(page.getByTestId('sdn-zone-cards').getByRole('article')).toHaveCount(5)
    await expect(page.getByTestId('sdn-vnet-cards').getByRole('article')).toHaveCount(6)
    await expect(page.getByTestId('sdn-zones')).toHaveCount(0)
    await expect(row(page, 'vnet', 'voice').locator('dt')).toHaveText(['State', 'Pending', 'Zone', 'Tag', 'Guests'])
    await expect(cell(row(page, 'vnet', 'voice'), 'Tag')).toHaveText('20staged: 21')
    await openRow(page, 'zone', 'lab')
    await expect(panel(page).getByTestId('sdn-panel-nodes')).toContainText('node4Errormissing vmbr7')
    expect(await overflow(page)).toBeLessThanOrEqual(0)
    await noAxe(page)
  })

  for (const theme of ['light', 'dark']) {
    test(`accessible, no page wider than its window, nothing cut off: ${theme}`, async ({ page }) => {
      await setTheme(page, theme)
      await page.goto(URL_)
      await expect(page.getByTestId('sdn-zones')).toBeVisible()
      await noAxe(page)
      for (const width of [320, 390, 640, 767, 768, 1024, 1440, 1920]) {
        await page.setViewportSize({ width, height: 844 })
        await expect(page.getByTestId(width < 768 ? 'sdn-zone-cards' : 'sdn-zones')).toBeVisible()
        await expect.poll(() => overflow(page), { message: String(width) }).toBeLessThanOrEqual(0)
        expect(await spills(page), String(width)).toEqual([])
        if (width === 390) await noAxe(page)
      }
      await page.getByTestId('sdn-dry-run').click()
      await panel(page).getByRole('button', { name: 'node3' }).click()
      await expect(panel(page).getByTestId('sdn-dry')).toBeVisible()
      await noAxe(page)
    })
  }
})

test.describe('the pve build, with the recorded answers of the API', () => {
  test.use({ baseURL: LIVE })
  const start = async (page, name = '', role = 'viewer') => {
    await page.goto(`/__mock/session?role=${role}`)
    await page.goto('/__mock/clusters?set=two')
    if (name) { await page.goto(`/__mock/sdn?case=${encodeURIComponent(name)}`); await expect(page.locator('body')).toContainText('"case"') }
    await page.goto('/c/lab2/network/sdn')
    await expect(page.getByTestId('sdn-tab')).toBeVisible()
  }

  test('a cluster without SDN: one line, no tables, no dry run', async ({ page }) => {
    await start(page)
    await expect(page.getByTestId('sdn-none')).toHaveText('No SDN zones')
    await expect(page.getByTestId('sdn-tab').locator('table')).toHaveCount(0)
    await expect(page.getByTestId('sdn-waiting')).toHaveCount(0)
    await noAxe(page)
  })

  test('only GET, the dry run only on request, and a node that does not answer', async ({ page }) => {
    const calls = []
    page.on('request', (r) => { if (r.url().includes('/network')) calls.push(`${r.method()} ${new URL(r.url()).pathname}`) })
    await page.goto('/__mock/session?role=viewer')
    await page.goto(URL_)
    await expect(page.getByTestId('sdn-asof')).toContainText('As read from Proxmox at')
    await page.getByTestId('sdn-dry-run').click()
    await expect(panel(page).getByTestId('sdn-dry-node')).toHaveCount(5)
    expect(calls.filter((c) => c.includes('dry-run'))).toEqual([])
    await panel(page).getByRole('button', { name: 'node1' }).click()
    await expect(panel(page).getByTestId('sdn-dry')).toBeVisible()
    await expect(panel(page).getByRole('button', { name: 'node5' })).toBeDisabled()  // offline by this answer, whatever the other pages say
    await page.route('**/network/sdn/dry-run/node4', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 595 } }))
    await panel(page).getByRole('button', { name: 'node4' }).click()
    await expect(panel(page).getByRole('alert')).toContainText('The dry run of node4 could not be read')
    await expect(panel(page)).not.toContainText('No difference')
    expect(calls.every((c) => c.startsWith('GET ') && !/^GET \/c\//.test(c.replace(/^GET \/c\/.*/, 'GET x')))).toBe(true)
    expect(calls.filter((c) => c.includes('dry-run'))).toEqual(['GET /api/v1/clusters/acme-lab/network/sdn/dry-run/node1', 'GET /api/v1/clusters/acme-lab/network/sdn/dry-run/node4'])
  })

  // Two halves, so that two workers can share them.
  for (const half of [0, 1]) test(`every recorded case renders: each object, and no value without its side (${half + 1} of 2)`, async ({ page }) => {
    test.setTimeout(120_000)
    const errors = []
    page.on('pageerror', (e) => errors.push(String(e)))
    for (const [name, { sdn }] of Object.entries(CASES).filter((_, k) => k % 2 === half)) {
      await start(page, name)
      await expect(page.getByTestId('sdn-zone'), name).toHaveCount(sdn.zones?.length ?? 0)
      await expect(page.getByTestId('sdn-vnet'), name).toHaveCount(sdn.vnets?.length ?? 0)
      await expect(page.getByTestId('fw-not-read'), name).toHaveCount((sdn.zones ? 0 : 1) + (sdn.vnets ? 0 : 1))
      await expect(page.getByTestId('fw-errors'), name).toHaveCount(sdn.errors.length ? 1 : 0)
      for (const [kind, list] of [['zone', sdn.zones], ['vnet', sdn.vnets]]) {
        for (const o of list ?? []) {
          await openRow(page, kind, o[kind])
          const waits = new Set(Object.keys(o.pending ?? {}).map((k) => (k === 'other_removed' ? 'other' : k)))  // one row for both
          for (const f of new Set([...Object.keys(o.running ?? {}), ...waits])) {
            const v = panel(page).getByRole('region', { name: 'Settings' }).locator(`[data-field=${f}]`)
            await expect(v.locator('[data-side=now]'), `${name} ${f}`).toHaveCount(o.running === null ? 0 : 1)  // what is new does not run
            await expect(v.locator('[data-side=staged]'), `${name} ${f}`).toHaveCount(waits.has(f) ? 1 : 0)
          }
          expect(await panel(page).innerText(), name).not.toMatch(/undefined|\[object|NaN|null/)
          await page.keyboard.press('Escape')
          await expect(panel(page)).toBeHidden()
        }
      }
      expect(await spills(page), name).toEqual([])
      expect(await page.getByTestId('sdn-tab').innerText(), name).not.toMatch(/undefined|\[object|NaN|null/)
    }
    expect(errors).toEqual([])
  })

  test('what was not read is said, never empty', async ({ page }) => {
    await start(page, 'zones, not permitted')
    await expect(page.getByTestId('fw-not-read')).toHaveText('Zones could not be read: the list of SDN zones (Proxmox does not permit it).')
    await expect(cell(row(page, 'vnet', 'staff'), 'State')).toHaveText('Unknownits zone office is not read')
    await expect(page.getByTestId('sdn-waiting')).toContainText('Not known whether something waits')
    await start(page, 'VNets')
    await expect(cell(row(page, 'zone', 'office'), 'VNets')).toHaveText('unknown')
    await start(page, 'subnets')
    await expect(cell(row(page, 'vnet', 'staff'), 'Subnets')).toHaveText('unknown')
    await start(page, 'the resources')
    await expect(cell(row(page, 'vnet', 'staff'), 'Guests')).toHaveText('unknown')
    await expect(cell(row(page, 'zone', 'office'), 'State')).toHaveText('Unknownnot read on lab-a')
    await start(page, 'a guest')
    await expect(cell(row(page, 'vnet', 'staff'), 'Guests')).toHaveText('not all guests read')
    await start(page, 'its reason is not read')
    await expect(cell(row(page, 'zone', 'office'), 'State')).toHaveText('Errorreason not known on lab-a')
  })

  test('a type, a setting and a state that Overvisor does not know are named', async ({ page }) => {
    await start(page, 'a kind that is not known, and values that make no sense')
    await expect(cell(row(page, 'zone', 'office'), 'Type')).toHaveText('newkind')
    await openRow(page, 'zone', 'office')
    await expect(panel(page).locator('[data-field=other]')).toHaveText('fabric')
    await expect(panel(page).locator('[data-field=mtu]')).toHaveText('unknown')
    await start(page, 'a state that is not known')
    await expect(cell(row(page, 'zone', 'office'), 'Pending')).toHaveText('UnknownBridge')
  })

  test('a node whose network was not read: not known what is staged there, in the line and beside its dry run', async ({ page }) => {
    await start(page, 'zone made again as another type, a node\'s network not read')
    await expect(page.getByTestId('sdn-staged-nodes')).toHaveText('Not known whether a network change is staged: lab-b')
    await page.getByTestId('sdn-dry-run').click()
    await panel(page).getByRole('button', { name: 'lab-b' }).click()
    await expect(panel(page).getByTestId('sdn-dry-staged')).toHaveText('Not known whether a network change is staged')
    await expect(panel(page).getByTestId('sdn-dry-interfaces')).toHaveText('InterfacesNo difference in interfaces.d/sdn.')
    await panel(page).getByRole('button', { name: 'lab-a' }).click()
    await expect(panel(page).getByTestId('sdn-dry-staged')).toHaveCount(0)
    await page.keyboard.press('Escape')
    await expect(cell(row(page, 'zone', 'office'), 'Type')).toHaveText('VLANstaged: VXLAN')
    await expect(cell(row(page, 'zone', 'office'), 'Pending')).toContainText('Type')
    await noAxe(page)
  })

  test('a subnet that was made again in another VNet: in the old one it runs, in the new one it waits', async ({ page }) => {
    await start(page, 'a subnet made again in another VNet, and an alias with a secret')
    await openRow(page, 'vnet', 'staff')
    await expect(panel(page).getByTestId('sdn-subnet')).toHaveText('10.20.60.0/24Deleted, not appliedGateway10.20.60.1')
    await expect(panel(page).locator('[data-field=alias]')).toHaveText('Guests, password: <redacted>staged: changed, content hidden')
    await page.keyboard.press('Escape')
    await openRow(page, 'vnet', 'voice')
    await expect(panel(page).getByTestId('sdn-subnet')).toHaveText('staged: 10.20.60.0/24New, not appliedGatewaystaged: 10.20.60.254')
  })

  test('a bridge that a node does not list is not OK', async ({ page }) => {
    await start(page, 'a bridge that is not listed')
    await expect(cell(row(page, 'zone', 'office'), 'State')).toHaveText('Unknownbridge vmbr9 is not listed on lab-a')
  })

  test('secrets of FRR: both lines look alike, and say that they changed', async ({ page }) => {
    await start(page, 'a dry run with secrets')
    await page.getByTestId('sdn-dry-run').click()
    await panel(page).getByRole('button', { name: 'lab-a' }).click()
    await expect(panel(page).getByTestId('sdn-dry-frr').locator('[data-hidden]')).toHaveText(['-', '+'].map((m) => new RegExp(`^\\${m} neighbor 10\\.20\\.0\\.32 password <redacted>changed, content hidden$`)))
    await noAxe(page)
  })

  test('refused, and an old answer', async ({ page }) => {
    await start(page)
    await page.goto('/__mock/mode?m=stale')
    await page.goto(URL_)
    await expect(page.getByTestId('fw-stale')).toContainText('Proxmox did not answer the last time')
    await page.goto('/__mock/mode?m=live')
    await page.route((u) => u.pathname === '/api/v1/clusters/lab2/network/sdn', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 500 } }))
    await page.goto('/c/lab2/network/sdn')
    await expect(page.getByRole('alert')).toContainText('The SDN of this cluster could not be read')
  })
})

test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  for (const theme of ['light', 'dark']) {
    test(theme, async ({ page }) => {
      await setTheme(page, theme)
      const shot = async (name, fullPage = true) => { await page.mouse.move(0, 0); await settled(page); await page.screenshot({ path: `docs/screenshots/network-sdn${name}-${theme}.png`, fullPage }) }
      await page.goto(URL_)
      await expect(page.getByTestId('sdn-zones')).toBeVisible()
      await shot('')
      await openRow(page, 'vnet', 'apps')
      await shot('-vnet', false)
      await page.keyboard.press('Escape')
      await page.getByTestId('sdn-dry-run').click()
      await panel(page).getByRole('button', { name: 'node2' }).click()
      await expect(panel(page).getByTestId('sdn-dry')).toBeVisible()
      await shot('-dry-run', false)
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto(URL_)
      await expect(page.getByTestId('sdn-zone-cards')).toBeVisible()
      await shot('-phone')
    })
  }
})
