// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: Network, Nodes. The prototype build shows acme-lab; the pve build gets the API's recorded answers from the mock
// (/__mock/network?case=…, fixtures/clu-01-synthetic/network-cases.json).
import AxeBuilder from '@axe-core/playwright'
import { readFileSync } from 'node:fs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const CASES = JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/network-cases.json', import.meta.url), 'utf8'))
const URL_ = '/c/acme-lab/network/nodes'
const row = (page, node, iface) => page.locator(`[data-testid=net-iface][data-node="${node}"][data-iface="${iface}"]`)
const head = (page, node) => page.locator(`[data-testid=net-node][data-node="${node}"]`)
const cell = (r, name) => r.locator(`[data-cell="${name}"]`)
const chips = (r) => cell(r, 'Carries').getByTestId('net-carry')
const panel = (page) => page.getByTestId('net-panel')
const noAxe = async (page) => expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
/** Elements whose content is wider than they are, inside the table's cells or the cards. */
const spills = (page) => page.evaluate(() => [...document.querySelectorAll('[data-testid=net-iface] [data-cell]')].filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => `${el.closest('[data-iface]').dataset.iface} ${el.dataset.cell}`))
/** In every cell "Carries": what begins a new line although it had room behind the one before it, and what stands out of order (known, unknown, from, staged). */
const loose = (page) => page.evaluate(() => [...document.querySelectorAll('[data-testid=net-iface] [data-cell="Carries"]')].flatMap((el) => {
  const name = `${el.closest('[data-iface]').dataset.node} ${el.closest('[data-iface]').dataset.iface}`
  const rank = (x) => (x.dataset.testid === 'net-unknown-staged' ? 4 : x.dataset.staged === 'true' ? 3 : ['net-carry', 'net-unknown', 'net-from'].indexOf(x.dataset.testid))
  const all = [...el.querySelectorAll('[data-testid=net-carry], [data-testid=net-unknown], [data-testid=net-from], [data-testid=net-unknown-staged]')]
  const right = (el.querySelector(':scope > div') ?? el).getBoundingClientRect().right
  return all.slice(1).flatMap((x, k) => {
    const [a, b] = [all[k].getBoundingClientRect(), x.getBoundingClientRect()]
    if (rank(all[k]) > rank(x)) return [`${name}: order of ${x.textContent}`]
    if (rank(all[k]) < 3 && rank(x) >= 3) return b.top >= a.bottom ? [] : [`${name}: ${x.textContent} is not on a line of its own`]
    if (rank(x) === 1 && b.top < a.bottom && Math.abs(a.top + a.bottom - b.top - b.bottom) > 1) return [`${name}: ${x.textContent} stands crooked`]
    if (rank(x) === 1 && x.firstElementChild.getBoundingClientRect().height !== b.height) return [`${name}: the button of ${x.textContent} is taller than its chip`]
    return b.top >= a.bottom && a.right + 4 + b.width <= right - 1 ? [`${name}: ${x.textContent}`] : []
  })
}))

test.use({ viewport: { width: 1440, height: 1000 } })

test.describe('acme-lab, the example data', () => {
  test('the way in, the columns, and every node with its interfaces', async ({ page }) => {
    await page.goto('/c/acme-lab/network')
    const tabs = page.getByTestId('network-tabs').getByRole('link')
    await expect(tabs).toHaveText(['Firewall', 'Nodes', 'SDN'])
    await tabs.nth(1).focus()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/c\/acme-lab\/network\/nodes$/)
    await expect(tabs.nth(1)).toHaveAttribute('aria-current', 'page')
    await expect(page.getByTestId('net-table').getByRole('columnheader', { name: /^(?!node)/ })).toHaveText(['Interface', 'Type', 'State', 'Address', 'Members', 'VLAN', 'MTU', 'Carries', 'Staged'])
    await expect(page.getByTestId('net-node')).toHaveText([/^node1$/, /^node2$/, /^node3Staged, not applied: 3 interfaces$/, /^node4$/, /^node5Offline$/])
    await expect(page.getByTestId('net-iface')).toHaveCount(31)
    await expect(page.getByTestId('net-count')).toHaveText('31 interfaces')
    await head(page, 'node3').getByRole('link', { name: 'node3' }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/nodes\/node3$/)
  })

  test('at once: what carries management, corosync or storage', async ({ page }) => {
    await page.goto(URL_)
    const bond = row(page, 'node1', 'bond0')
    await expect(chips(bond)).toHaveText(['Management', 'Corosync link 0', 'Storage files-smb, san-iscsi +1', 'Migration', 'Backup backup-a, backup-a-enc +1', '11 guests, 9 running'])
    await expect(cell(bond, 'Carries').getByTestId('net-from')).toHaveText('from vmbr0, bond0.30, bond0.31')
    await expect(chips(row(page, 'node1', 'eno1'))).toHaveText(['Corosync link 1'])
    await expect(cell(row(page, 'node4', 'vmbr1'), 'Carries')).toHaveText('—')
    // one look for "Unknown", however many reasons there are; they are in the panel, which it opens
    await expect(cell(bond, 'Carries').getByTestId('net-unknown')).toHaveText('Unknown: storage')
    await expect(cell(row(page, 'node3', 'bond0.40'), 'Carries')).toHaveText('staged: Unknown: storage')
    // these three look different from the others, in both themes, and never like a state
    for (const theme of ['light', 'dark']) {
      await page.evaluate((t) => document.documentElement.classList.toggle('dark', t === 'dark'), theme)
      const looks = await chips(bond).evaluateAll((all) => all.map((el) => { const s = getComputedStyle(el); return [el.dataset.critical, s.backgroundColor, s.color].join('|') }))
      expect(new Set(looks.filter((l) => l.startsWith('true'))).size).toBe(1)
      expect(new Set(looks).size).toBe(2)
      expect(looks[0].split('|')[1]).not.toBe(looks.at(-1).split('|')[1])
    }
    // in sight without scrolling sideways, the staged change too
    await expect(cell(row(page, 'node3', 'eno1'), 'Staged').getByTestId('fw-chip')).toBeAttached()
    expect(await page.getByRole('region', { name: /^Interfaces/ }).evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1)
    await expect(chips(bond).first()).toBeInViewport({ ratio: 1 })
  })

  test('what an interface carries takes no more lines than it must: wide, narrow and on a phone', async ({ page }) => {
    for (const width of [1920, 1440, 1024, 390]) {
      await page.setViewportSize({ width, height: 1000 })
      await page.goto(URL_)
      await expect(page.getByTestId('net-iface')).toHaveCount(31)
      await page.evaluate(() => document.fonts.ready)
      expect(await loose(page), `${width}`).toEqual([])
      expect(await spills(page), `${width}`).toEqual([])
    }
  })

  test('at once: what is staged and does not run', async ({ page }) => {
    await page.goto(URL_)
    const eno1 = row(page, 'node3', 'eno1')
    await expect(cell(eno1, 'MTU')).toHaveText('not setstaged: 9000')
    await expect(cell(eno1, 'MTU').locator('[data-side=now]')).toHaveText('not set')
    await expect(cell(eno1, 'Staged')).toHaveText('Changed, not appliedMTU')
    const added = row(page, 'node3', 'bond0.40')
    await expect(cell(added, 'State')).toHaveText('Not running')
    await expect(cell(added, 'Address')).toHaveText('staged: 10.20.40.23/24')
    await expect(cell(added, 'VLAN')).toHaveText('staged: 40 on bond0')
    await expect(cell(added, 'Staged')).toHaveText('New, not applied')
    await expect(added.locator('[data-side=now]')).toHaveCount(0)
    await expect(cell(row(page, 'node3', 'vmbr9'), 'Staged')).toHaveText('Removed, not applied')
    await expect(cell(row(page, 'node1', 'eno1'), 'Staged')).toHaveText('—')
    // no other row has a staged value
    expect(await page.locator('[data-side=staged]').evaluateAll((all) => [...new Set(all.map((e) => { const r = e.closest('[data-iface]').dataset; return `${r.node} ${r.iface}` }))])).toEqual(['node3 bond0.40', 'node3 eno1'])
  })

  test('amber only for a link that should be up, and for what is staged', async ({ page }) => {
    await page.goto(URL_)
    await expect(cell(row(page, 'node4', 'ens1f0'), 'State')).toHaveText('Down')
    await expect(chips(row(page, 'node4', 'ens1f0')).first()).toHaveText('Management')
    expect(await page.locator('[data-testid=fw-chip][data-tone=warn]').evaluateAll((all) => all.map((e) => e.textContent))).toEqual(
      ['Staged, not applied: 3 interfaces', 'New, not applied', 'Changed, not applied', 'Removed, not applied', 'Down'])
  })

  test('the staged change in the side panel, with the keyboard', async ({ page }) => {
    await page.goto(URL_)
    const button = head(page, 'node3').getByTestId('net-pending')
    await button.focus()
    await page.keyboard.press('Enter')
    await expect(panel(page)).toBeVisible()
    await expect(panel(page).getByTestId('panel-title')).toHaveText('Staged change')
    await expect(panel(page).getByTestId('net-applied-from')).toHaveText('Applied only from Proxmox.')
    const diff = panel(page).getByTestId('net-diff')
    await expect(diff.locator('[data-side=now]').first()).toHaveText('-auto vmbr9')
    await expect(diff.locator('[data-side=staged]').first()).toContainText('mtu 9000')
    await expect(diff.locator('[data-side=staged]')).toHaveCount(6)
    // the whole text, line by line, as Proxmox wrote it
    const text = JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/network-acme-lab.json', import.meta.url), 'utf8')).nodes[2].pending.text
    expect(await diff.locator('code > span').evaluateAll((all) => all.map((e) => e.textContent))).toEqual(text.replace(/\n$/, '').split('\n'))
    await expect(panel(page).getByRole('button')).toHaveText([''])  // Close, and nothing that applies
    await noAxe(page)
    await page.keyboard.press('Escape')
    await expect(panel(page)).toBeHidden()
    await expect(button).toBeFocused()
    await cell(row(page, 'node3', 'eno1'), 'Staged').getByRole('button').click()
    await expect(diff).toBeVisible()
  })

  test('an interface in the side panel: every setting, and how each chip is known', async ({ page }) => {
    await page.goto(URL_)
    await row(page, 'node1', 'ens1f0').getByTestId('net-open').click()
    await expect(panel(page).getByTestId('panel-title')).toHaveText('ens1f0')
    const list = panel(page).getByTestId('net-carry-list').getByRole('listitem')
    await expect(list).toHaveCount(13)
    await expect(list.last()).toHaveText('Unknown storage san-iscsi: may carry another path of the iSCSI storage san-iscsifrom vmbr0 through bond0')
    await expect(list.first()).toHaveText('Management 10.20.0.21its address · from vmbr0 through bond0')
    await expect(list.nth(1)).toContainText("Overvisor's endpoint")
    await page.keyboard.press('Escape')
    await row(page, 'node3', 'eno1').getByTestId('net-open').click()
    await expect(panel(page).locator('[data-field=mtu]')).toHaveText('not setstaged: 9000')
    await panel(page).getByTestId('net-show-change').click()
    await expect(panel(page).getByTestId('net-diff')).toBeVisible()
    await expect.poll(() => page.evaluate(() => document.querySelector('[data-testid=net-panel]').contains(document.activeElement))).toBe(true)
  })

  test('the filters, in the address of the page', async ({ page }) => {
    await page.goto(URL_)
    await page.getByLabel('Carries').selectOption({ label: 'Corosync' })
    await expect(page).toHaveURL(/nodes\?carries=corosync$/)
    await expect(page.getByTestId('net-count')).toHaveText('20 of 31 interfaces')
    await expect(row(page, 'node1', 'bond0.30')).toHaveCount(0)
    await expect(head(page, 'node5')).toBeVisible()  // nobody knows what it carries
    await page.getByLabel('Node', { exact: true }).selectOption('node2')
    await expect(page).toHaveURL(/carries=corosync&node=node2$/)
    await expect(page.getByTestId('net-iface')).toHaveCount(5)
    await page.goto(`${URL_}?node=node9`)
    await expect(page.getByTestId('net-none')).toHaveText('This cluster has no node node9.')
    await page.goto(`${URL_}?node=node2&carries=sdn`)
    await expect(page.getByTestId('net-none')).toHaveText('No interface matches.')
  })

  test('what the page never knows is said once', async ({ page }) => {
    await page.goto(URL_)
    await expect(page.getByTestId('net-not-read')).toHaveText("Every nodeUnknownroutes, post-up lines, interfaces from other files, cards passed to guests, further iSCSI portals, Ceph's own networks, multicast, services outside Proxmox. Up and down are as Proxmox last read the node's network file.")
    await expect(page.getByTestId('net-not-read')).toHaveCount(1)
  })

  test('nothing here can change anything', async ({ page }) => {
    await page.goto(URL_)
    await expect(page.getByTestId('net-table')).toBeVisible()
    const names = await page.getByTestId('net-tab').getByRole('button').evaluateAll((all) => all.map((b) => b.getAttribute('aria-label')))
    expect(names).toHaveLength(31 + 4 + 29)  // a name each, the staged changes, and the unknown ones
    for (const n of names) expect(n).toMatch(/: details$|\. Show the staged change$|: (staged: )?Unknown(: [a-zA-Z, ]+)?\. Show why$/)
    await expect(page.getByTestId('net-tab').locator('input, textarea, form')).toHaveCount(0)
  })

  test('Ctrl K finds it', async ({ page }) => {
    await page.goto('/c/acme-lab/guests')
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
    await page.keyboard.press('Control+k')
    await page.getByRole('combobox', { name: /^Search/ }).fill('interfaces')
    await page.getByRole('option', { name: /^Node networks/ }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/network\/nodes$/)
  })

  test('on a phone one card per interface, with the same facts', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(URL_)
    await expect(page.getByTestId('net-cards')).toBeVisible()
    await expect(page.getByTestId('net-table')).toHaveCount(0)
    await expect(page.getByTestId('net-iface')).toHaveCount(31)
    const eno1 = row(page, 'node3', 'eno1')
    await expect(eno1.locator('dt')).toHaveText(['State', 'Carries', 'Staged', 'Type', 'Address', 'MTU'])
    await expect(cell(eno1, 'MTU')).toHaveText('not setstaged: 9000')
    await eno1.getByTestId('net-staged').click()
    await expect(panel(page).getByTestId('net-diff')).toBeVisible()
    expect(await overflow(page)).toBeLessThanOrEqual(0)
    await noAxe(page)
  })

  for (const theme of ['light', 'dark']) {
    test(`accessible, no page wider than its window, nothing cut off: ${theme}`, async ({ page }) => {
      await setTheme(page, theme)
      await page.goto(URL_)
      await expect(page.getByTestId('net-table')).toBeVisible()
      await noAxe(page)
      for (const width of [320, 390, 640, 767, 768, 1024, 1440, 1920]) {
        await page.setViewportSize({ width, height: 844 })
        await expect(page.getByTestId(width < 768 ? 'net-cards' : 'net-table')).toBeVisible()
        await expect.poll(() => overflow(page), { message: String(width) }).toBeLessThanOrEqual(0)
        expect(await spills(page), String(width)).toEqual([])
        if (width === 390) await noAxe(page)
      }
    })
  }
})

test.describe('the pve build, with the recorded answers of the API', () => {
  test.use({ baseURL: LIVE })
  const start = async (page, name = '', role = 'viewer') => {
    await page.goto(`/__mock/session?role=${role}`)
    await page.goto('/__mock/clusters?set=two')
    if (name) { await page.goto(`/__mock/network?case=${encodeURIComponent(name)}`); await expect(page.locator('body')).toContainText(name) }
    await page.goto('/c/lab2/network/nodes')
    await expect(page.getByTestId('net-table')).toBeVisible()
  }

  test('acme-lab, the node page\'s link, and only GET', async ({ page }) => {
    const calls = []
    page.on('request', (r) => { if (r.url().includes('/network')) calls.push(r.method()) })
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/c/acme-lab/nodes/node3')
    await page.getByTestId('node-network').getByRole('link', { name: 'Network page' }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/network\/nodes\?node=node3$/)
    await expect(page.getByTestId('net-iface')).toHaveCount(9)
    await expect(page.getByTestId('net-asof')).toContainText('As read from Proxmox at')
    expect(new Set(calls)).toEqual(new Set(['GET']))
  })

  test('every recorded case renders: each interface, each unknown with its reason, no value without its side', async ({ page }) => {
    test.setTimeout(120_000)
    const errors = []
    page.on('pageerror', (e) => errors.push(String(e)))
    for (const [name, answer] of Object.entries(CASES)) {
      await start(page, name)
      await expect(page.getByTestId('net-iface'), name).toHaveCount(answer.nodes.reduce((s, n) => s + n.interfaces.length, 0))
      await expect(page.getByTestId('fw-error'), name).toHaveCount(new Set(answer.errors.map((e) => e.scope)).size)
      for (const n of answer.nodes) for (const i of n.interfaces) {
        const r = row(page, n.node, i.iface)
        for (const [id, after, text] of [['net-unknown', false, 'Unknown'], ['net-unknown-staged', true, 'staged: Unknown']]) {
          const about = i.carries.filter((c) => c.what === 'unknown' && c.after === after).map((c) => /^(?:management|corosync|storage|migration|backup|guests|SDN)(?=[ :])/.exec(c.detail)?.[0])
          const kinds = about.every(Boolean) ? `: ${[...new Set(about)].join(', ')}` : ''
          await expect(cell(r, 'Carries').getByTestId(id), `${name}: ${i.iface}`).toHaveText(about.length ? [text + kinds] : [])
        }
        if (i.running?.mtu !== undefined) await expect(cell(r, 'MTU').locator('[data-side=now]'), `${name}: ${i.iface}`).toHaveText(i.running.mtu === null ? 'not set' : String(i.running.mtu))
      }
      expect(await spills(page), name).toEqual([])
      expect(await page.getByTestId('net-tab').innerText(), name).not.toMatch(/undefined|\[object|NaN|null/)
    }
    expect(errors).toEqual([])
  })

  test('a card taken out of the management bridge: it still carries it, and what runs is said first', async ({ page }) => {
    await start(page, 'staged: a card out of its bridge')
    const eno1 = row(page, 'lab-a', 'eno1')
    await expect(chips(eno1).first()).toHaveText('Management')
    await expect(cell(eno1, 'Members')).toHaveText('part of vmbr0staged: none')
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Members')).toHaveText('eno1staged: none')
  })

  test('what only the staged change would bring is amber and says so', async ({ page }) => {
    await start(page, 'staged: a new way to a storage')
    await expect(chips(row(page, 'lab-a', 'eno2'))).toHaveText(['staged: Storage san2'])
    await expect(chips(row(page, 'lab-a', 'eno2'))).toHaveAttribute('data-staged', 'true')
  })

  test('an unknown that is only true once the change is applied stands with the staged part, in the cell and in the panel', async ({ page }) => {
    await start(page, 'staged: another address')
    const carries = cell(row(page, 'lab-a', 'vmbr0'), 'Carries')
    await expect(carries.getByTestId('net-unknown')).toHaveText('Unknown: storage')
    await expect(carries.getByTestId('net-carries-staged')).toHaveText('staged: Unknown: corosync, management, migration')
    expect(await loose(page)).toEqual([])
    await carries.getByTestId('net-unknown-staged').focus()
    await page.keyboard.press('Enter')
    await expect(panel(page).getByTestId('net-carry-list')).not.toContainText('no interface has the address')
    const later = panel(page).getByRole('region', { name: 'Only when the staged change is applied' })
    await expect(later.getByRole('listitem')).toHaveText(['corosync link 0', 'management', 'migration'].map((w) => `Unknown ${w}: no interface has the address 10.20.0.31`))
    await noAxe(page)
  })

  test('a changed secret: both lines look alike, and say that they changed', async ({ page }) => {
    await start(page, 'staged: a secret that is changed')
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Staged')).toHaveText('Changed, not appliedMTU')
    await head(page, 'lab-a').getByTestId('net-pending').click()
    await expect(panel(page).getByTestId('net-diff').locator('[data-hidden]')).toHaveText(['-', '+'].map((m) => new RegExp(`^\\${m}\\s*post-up /usr/bin/tunnel <redacted>changed, content hidden$`)))
    await noAxe(page)
  })

  test('a node that serves a storage, further iSCSI paths, a zone that will run here', async ({ page }) => {
    const eno2 = cell(row(page, 'lab-a', 'eno2'), 'Carries')
    await start(page, 'a node that serves a storage')
    await expect(eno2).toHaveText('Storage files1')
    await row(page, 'lab-a', 'eno2').getByTestId('net-open').click()
    await expect(panel(page).getByTestId('net-carry-list')).toHaveText('Storage files1, 10.20.50.31this node serves it')
    await start(page, 'an iSCSI storage')
    await expect(eno2).toHaveText('Unknown: storage')
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Carries').getByTestId('net-unknown')).toHaveText('Unknown: storage')  // also with a known role
    await expect(cell(row(page, 'lab-a', 'eno3'), 'Carries')).toHaveText('—')
    await start(page, 'sdn: a zone that will run on every node')
    await expect(eno2).toHaveText('staged: SDN zone office (VNet staff)')
    await expect(eno2.getByTestId('net-from')).toHaveCount(0)
    await row(page, 'lab-a', 'eno2').getByTestId('net-open').click()
    await expect(panel(page).getByRole('region', { name: 'Only when SDN is applied' }).getByRole('listitem')).toHaveText([/^SDN zone office \(VNet staff\)/])
    await expect(panel(page)).not.toContainText('Only when the staged change is applied')
  })

  test('what the node\'s staged change brings, and apart from it what SDN\'s apply brings', async ({ page }) => {
    await start(page, 'sdn: and a staged change')
    await expect(cell(row(page, 'lab-a', 'eno3'), 'Carries')).toHaveText('staged: 1 guest, 1 runningstaged: SDN zone office (VNet staff)')
    await row(page, 'lab-a', 'eno3').getByTestId('net-open').click()
    await expect(panel(page).getByRole('region', { name: 'Only when the staged change is applied' }).getByRole('listitem')).toHaveText([/^Guests 1 guest, 1 running/])
    await expect(panel(page).getByRole('region', { name: 'Only when SDN is applied' }).getByRole('listitem')).toHaveText([/^SDN zone office/])
    await noAxe(page)
  })

  test('the type and an address from DHCP: what runs first, then what is staged', async ({ page }) => {
    await start(page, 'staged: a bridge of Open vSwitch in place of a Linux bridge')
    const vmbr1 = row(page, 'lab-a', 'vmbr1')
    await expect(cell(vmbr1, 'Type')).toHaveText('Bridgestaged: OVS bridge')
    await vmbr1.getByTestId('net-open').click()
    await expect(panel(page).locator('[data-field=type]')).toHaveText('Bridgestaged: OVS bridge')
    await start(page, 'staged: from DHCP to a fixed address')
    await expect(cell(row(page, 'lab-a', 'eno2'), 'Address')).toHaveText('unknownstaged: 10.20.50.31/24gateway unknownstaged: not set')
  })

  test('an interface that Proxmox does not list: unknown on what it may run on, and a card that is up without a reason', async ({ page }) => {
    await start(page, 'guests on a bridge that is not listed')
    for (const n of ['bond0', 'eno2', 'eno3', 'eno4']) await expect(cell(row(page, 'lab-a', n), 'Carries').getByTestId('net-unknown'), n).toHaveText('Unknown: guests')
    await start(page, 'a card that is up, and nobody says what for')
    await expect(cell(row(page, 'lab-a', 'eno2'), 'Carries')).toHaveText('Unknown')
    await expect(cell(row(page, 'lab-a', 'eno3'), 'Carries')).toHaveText('—')
    await row(page, 'lab-a', 'eno2').getByTestId('net-unknown').click()
    await expect(panel(page).getByTestId('net-carry-list')).toHaveText("Unknown eno2 is up, but Proxmox's network file does not say what for")
    await start(page, 'a VLAN without its raw device')
    await expect(cell(row(page, 'lab-a', 'vlan40'), 'VLAN')).toHaveText('40 on unknown')
  })

  test('a diff that cannot be read: running values are unknown, never the staged ones', async ({ page }) => {
    await start(page, 'staged: no text')
    await expect(head(page, 'lab-a')).toContainText('the staged change could not be read completely')
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Address').locator('[data-side=now]').first()).toHaveText('unknown')
    await expect(cell(row(page, 'lab-a', 'vmbr0'), 'Staged')).toHaveText('Changed, not appliedwhat changes is not known')
    await head(page, 'lab-a').getByTestId('net-pending').click()
    await expect(panel(page)).toContainText("Proxmox's diff could not be read.")
  })

  test('a node that was not read, one that is offline, one without interfaces', async ({ page }) => {
    await start(page, 'failed: a node, cut off')
    await expect(head(page, 'lab-a')).toHaveText('lab-aUnknowncould not be read: no answer')
    await start(page, 'one node offline')
    await expect(head(page, 'lab-b')).toHaveText('lab-bOffline')
    await start(page, 'a node without interfaces')
    await expect(head(page, 'lab-a')).toHaveText('lab-aNo interfaces')
  })

  test('a part that could not be read: named above, and unknown where it matters; a guest is a link', async ({ page }) => {
    await start(page, 'failed: storage')
    await expect(page.getByTestId('fw-errors')).toContainText('the list of storages: Proxmox does not permit it')
    await row(page, 'lab-a', 'vmbr0').getByTestId('net-unknown').click()
    await expect(panel(page).getByTestId('net-carry-list').getByRole('listitem').last()).toHaveText('Unknown storage: the list of storages could not be read (not permitted)')
    await page.keyboard.press('Escape')
    await page.getByLabel('Carries').selectOption('unknown')
    await expect(page.getByTestId('net-iface')).toHaveCount(4)
    await start(page, 'failed: a guest')
    await expect(page.getByTestId('fw-errors').getByRole('link')).toHaveAttribute('href', '/c/lab2/guests/202/firewall')
  })

  test('refused, and an old answer', async ({ page }) => {
    await start(page)
    await page.goto('/__mock/mode?m=stale')
    await page.goto('/c/acme-lab/network/nodes')
    await expect(page.getByTestId('fw-stale')).toContainText('Proxmox did not answer the last time')
    await page.route((u) => u.pathname === '/api/v1/clusters/lab2/network', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 500 } }))
    await page.goto('/__mock/mode?m=live')
    await page.goto('/c/lab2/network/nodes')
    await expect(page.getByRole('alert')).toContainText('The network of the nodes could not be read')
    await expect(page.getByRole('alert')).not.toContainText('it is off')
  })
})

test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  for (const theme of ['light', 'dark']) {
    test(theme, async ({ page }) => {
      await setTheme(page, theme)
      const shot = async (name, width, fullPage = true) => { await page.mouse.move(0, 0); await page.screenshot({ path: `docs/screenshots/network-${name}-${theme}.png`, fullPage }) }
      await page.setViewportSize({ width: 1920, height: 1080 })
      await page.goto(URL_)
      await expect(page.getByTestId('net-table')).toBeVisible()
      await shot('nodes')
      await head(page, 'node3').getByTestId('net-pending').click()
      await expect(panel(page).getByTestId('net-diff')).toBeVisible()
      await shot('nodes-staged', 1920, false)
      await page.keyboard.press('Escape')
      await row(page, 'node3', 'eno1').getByTestId('net-open').click()
      await expect(panel(page).getByTestId('net-carry-list')).toBeVisible()
      await shot('nodes-interface', 1920, false)
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto(`${URL_}?node=node3`)
      await expect(page.getByTestId('net-cards')).toBeVisible()
      await shot('nodes-phone')
    })
  }
})
test.describe('screenshots of what is not known', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ baseURL: LIVE })
  for (const theme of ['light', 'dark']) {
    test(theme, async ({ page }) => {
      await setTheme(page, theme)
      await page.goto('/__mock/session?role=viewer')
      await page.goto(`/__mock/network?case=${encodeURIComponent('many names')}`)
      await page.goto('/c/lab2/network/nodes')
      await expect(page.getByTestId('net-table')).toBeVisible()
      await page.screenshot({ path: `docs/screenshots/network-nodes-unknown-${theme}.png`, fullPage: true })
      const open = async (name, id, shown, file) => {
        await page.goto(`/__mock/network?case=${encodeURIComponent(name)}`)
        await page.goto('/c/lab2/network/nodes')
        await page.getByTestId('net-tab').getByTestId(id).first().click()
        await expect(panel(page).getByTestId(shown).first()).toBeVisible()
        await page.mouse.move(0, 0)
        await page.screenshot({ path: `docs/screenshots/network-nodes-${file}-${theme}.png` })
      }
      await open('staged: another address', 'net-unknown-staged', 'net-carry-list-staged', 'later')
      await open('staged: a secret that is changed', 'net-pending', 'net-diff', 'hidden')
      await page.goto(`/__mock/network?case=${encodeURIComponent('sdn: and a staged change')}`)
      await page.goto('/c/lab2/network/nodes')
      await row(page, 'lab-a', 'eno3').getByTestId('net-open').click()
      await expect(panel(page).getByTestId('net-carry-list-sdn')).toBeVisible()
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `docs/screenshots/network-nodes-sdn-${theme}.png` })
    })
  }
})
