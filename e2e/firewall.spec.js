// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the firewall pages as they are read; changing a guest's firewall is in firewall-write.spec.js. The prototype build shows acme-lab; the pve build gets the generated answers of both clusters
// from the mock API, or from here where a test needs changed copies: what could not be read, and answers of different moments.
import AxeBuilder from '@axe-core/playwright'
import { readFileSync } from 'node:fs'
import { expect, setTheme, test } from './helpers'
import { healthy } from '../src/lib/fwhealthy.test-util.js'

// the example's node2 uses nftables, and two entries that Proxmox marks as faulty are in files it reads
const FAULT = "this node's firewall cannot apply its files: rule 4 of the cluster has an error (source: no such alias 'dc/old-office'); the entry dc/old-office of the IP set management of the cluster has an error (cidr: no such alias 'dc/old-office')"

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const load = (lab) => JSON.parse(readFileSync(new URL(`../fixtures/clu-01-synthetic/firewall-${lab}.json`, import.meta.url), 'utf8'))
const level = (page, key) => page.locator(`[data-testid=fw-level][data-level="${key}"]`)
const guestRow = (page, vmid) => page.locator(`[data-testid=fw-guest][data-vmid="${vmid}"]`)
const ruleIn = (scope, pos) => scope.locator(`[data-testid=fw-rule][data-pos="${pos}"]`)
const statusOf = (row) => row.locator('[data-cell=status]')
const err = (scope, node = null, vmid = null, error = 'timeout') => ({ scope, node, vmid, error })

const CLOCK_OFFSET = Number(process.env.CLOCK_OFFSET_MS) || 0  // screenshots only (playwright.config.js)

test.use({ viewport: { width: 1440, height: 1000 } })

/** Answers of the API for the pve build. A number instead of data is an HTTP error. */
async function serve(page, { firewall, guests, vms, doors }, { cid = 'acme-lab', role = 'viewer', stale = false } = {}) {
  await page.goto(`/__mock/session?role=${role}`)
  await page.goto('/__mock/clusters?set=two')
  const base = `/api/v1/clusters/${cid}`
  const answer = (data) => (r) => r.fulfill(typeof data === 'number' ? { status: data, json: { error: 'pve_error', upstream_status: 500 } } : { json: { data, fetched_at: (Date.now() + CLOCK_OFFSET) / 1000 - 5, stale } })
  await page.route((u) => u.pathname === `${base}/firewall`, answer(firewall))
  await page.route((u) => u.pathname === `${base}/firewall/guests`, answer(guests))
  if (doors) await page.route((u) => u.pathname === `${base}/firewall/doors`, answer(doors)) // of the same example
  await page.route((u) => u.pathname.startsWith(`${base}/vms/`) && u.pathname.endsWith('/firewall'), (r) => answer(vms[r.request().url().split('/').at(-2)])(r))
}
const noAxe = async (page) => expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])

test.describe('acme-lab, the example data', () => {
  test('the way in and the Levels table', async ({ page }) => {
    await page.goto('/c/acme-lab')
    const nav = page.getByRole('navigation', { name: 'Main' })
    await nav.getByRole('link', { name: 'Network' }).focus()
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/c\/acme-lab\/network$/)
    await expect(nav.getByRole('link', { name: 'Network' })).toHaveAttribute('aria-current', 'page')
    await expect(page.getByTestId('network-tabs').getByRole('link')).toHaveText(['Firewall', 'Nodes', 'SDN'])
    await expect(page.getByTestId('network-page')).not.toContainText('Changes come with a later version')
    await expect(page.getByTestId('fw-levels').getByRole('columnheader')).toHaveText(['Level', 'Configured', 'Really filtering', 'Backend', 'Rules (on / total)', 'Policy in', 'Policy out', 'Policy forward'])
    await expect(level(page, 'cluster').getByRole('cell')).toHaveText(['On', 'Filtering on 3 of 5 nodesthe firewall of node5 is offnode2 is not up to date', 'per node', '4 / 5', 'DROP', 'ACCEPTdefault', 'ACCEPT'])
    await expect(level(page, 'node/node1').getByRole('cell').last()).toHaveText('—')
    await expect(level(page, 'node/node2')).toContainText('nftables')
    await expect(level(page, 'node/node5').getByRole('cell').nth(1)).toHaveText('Not filteringthe firewall of node5 is off')
    await expect(level(page, 'guests')).toContainText('Guests (5 of 27 filtering, 1 unknown)')
    await expect(page.getByTestId('fw-cluster-off')).toHaveCount(0)
    await page.goto('/c/acme-lab/network/firewall')
    await expect(page.getByTestId('fw-levels')).toBeVisible()
    await page.goto('/c/acme-lab/network/nothing')
    await expect(page.getByRole('alert')).toContainText('No tab "nothing"')
  })

  test('rules: the columns, and the reason next to every chip', async ({ page }) => {
    await page.goto('/c/acme-lab/network')
    const cluster = page.getByTestId('fw-cluster-rules')
    await expect(cluster.getByRole('heading')).toHaveText('Cluster rules (nodes)')
    await expect(cluster).not.toContainText('Cluster rules apply to the nodes, not to guests.')
    await expect(cluster.getByRole('columnheader')).toHaveText(['#', 'On', 'Type', 'Action', 'Macro', 'Protocol', 'Source', 'Source port', 'Destination', 'Dest. port', 'Interface', 'Log', 'Comment', 'Status'])
    await expect(statusOf(ruleIn(cluster, 0))).toHaveText('Active on 3 of 5 nodesthe firewall of node5 is offthe firewall of node2 cannot apply its files')
    await expect(statusOf(ruleIn(cluster, 2))).toContainText('needs the nftables firewall on node1, node3, node4 and node5')
    await expect(statusOf(ruleIn(cluster, 3))).toHaveText('Not activethe rule is switched off')
    await expect(statusOf(ruleIn(cluster, 4))).toHaveText("Blocks every change on node2Proxmox reports an error: source: no such alias 'dc/old-office'")
    const group = (g) => page.locator(`[data-testid=fw-group][data-group="${g}"]`)
    await expect(group('backup-clients').getByTestId('fw-used-by')).toHaveText('Used by: not used by any rule')
    await expect(statusOf(ruleIn(group('backup-clients'), 0))).toHaveText('Not activegroup not used by any rule')
    await expect(group('webservers').getByTestId('fw-used-by').getByRole('link')).toHaveText(['web1', 'web2'])
    await expect(page.getByTestId('fw-aliases')).toContainText('10.20.9.0/24')
    await expect(page.getByTestId('fw-ipsets')).toContainText('Excluded (nomatch)')
    await expect(page.locator('[data-set=printers]')).toContainText('No entries')
    await expect(page.locator('[data-set=management]').last()).toContainText("Blocks every change on node2Proxmox reports an error: cidr: no such alias 'dc/old-office'skipped on the nodes with iptables")
  })

  test('Ctrl K finds the Network page and opens it under this cluster', async ({ page }) => {
    await page.goto('/c/acme-lab/guests')
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
    await page.keyboard.press('Control+k')
    await page.getByRole('combobox', { name: /^Search/ }).fill('firewall')
    await page.getByRole('option', { name: /^Network/ }).click()
    await expect(page).toHaveURL(/\/c\/acme-lab\/network$/)
  })

  test('R8: the Status column shows that it lies over the others: a line and a shadow, in both themes', async ({ page }) => {
    for (const theme of ['light', 'dark']) {
      await setTheme(page, theme)
      await page.goto('/c/acme-lab/network')
      const table = page.getByTestId('fw-cluster-rules').getByRole('region')
      expect(await table.evaluate((el) => el.scrollWidth - el.clientWidth), 'columns are covered at 1440 px').toBeGreaterThan(0)
      // real pixels: the strip left of the column, with its edge and without it
      const row = ruleIn(table, 2)
      await row.scrollIntoViewIfNeeded()
      for (const cell of [table.getByRole('columnheader', { name: 'Status' }), statusOf(row)]) {
        const box = await cell.boundingBox()
        const strip = () => page.screenshot({ clip: { x: box.x - 12, y: box.y + 2, width: 12, height: box.height - 4 }, animations: 'disabled' })
        const edge = await strip()
        const off = await page.addStyleTag({ content: '[data-testid=fw-rules] ::before { display: none !important }' })
        expect((await strip()).equals(edge), theme).toBe(false)
        await off.evaluate((el) => el.remove())
        expect((await strip()).equals(edge), `${theme}: the pictures are stable`).toBe(true)
      }
      // and only while it covers something: not when scrolled to the end, not in a wide window
      const edgeShown = () => statusOf(row).evaluate((el) => getComputedStyle(el, '::before').display)
      expect(await edgeShown()).toBe('block')
      await table.evaluate((el) => { el.scrollLeft = el.scrollWidth })
      await expect.poll(edgeShown).toBe('none')
      await page.setViewportSize({ width: 1920, height: 1000 })
      await expect.poll(edgeShown).toBe('none')
      await page.setViewportSize({ width: 1440, height: 1000 })
    }
  })

  test('R4: beside another value the chip never leaves its own column, at any width', async ({ page }) => {
    for (const [path, box] of [['guests/224/firewall', 'fw-guest-status'], ['guests/227/firewall', 'fw-guest-status'], ['nodes/node5', 'fw-node-status']]) {
      await page.goto(`/c/acme-lab/${path}`)
      await expect(page.getByTestId(box)).toBeVisible()
      for (const width of [320, 360, 375, 640, 768, 800, 1024, 1440]) {
        await page.setViewportSize({ width, height: 844 })
        const over = await page.getByTestId(box).evaluate((el) => {
          const chip = el.querySelector('[data-testid=fw-chip]')
          return chip.getBoundingClientRect().right - chip.closest('dd').getBoundingClientRect().right
        })
        expect.soft(over, `${path} ${width}`).toBeLessThanOrEqual(0.5)
      }
    }
  })

  test('"Not active only", with the keyboard', async ({ page }) => {
    await page.goto('/c/acme-lab/network')
    await expect(page.getByTestId('fw-rule')).toHaveCount(12)
    const toggle = page.getByTestId('fw-inactive-only')
    await expect(toggle).toHaveText('Not active only (5)')
    await toggle.focus()
    await page.keyboard.press('Space')
    await expect(toggle).toHaveAttribute('aria-pressed', 'true')
    await expect(page.getByTestId('fw-rule')).toHaveCount(5)
    await page.keyboard.press('Space')
    await expect(page.getByTestId('fw-rule')).toHaveCount(12)
  })

  test('each guest case: in the list, and on the guest page behind the name', async ({ page }) => {
    const cases = [
      [251, 'web1', 'Filtering', 'Active'], [205, 'db1', 'Not filteringno NIC of this guest has the firewall flag', 'Not activeno NIC of this guest has the firewall flag'],
      [236, 'helpdesk1', 'Not filteringguest firewall is off', 'Not activeguest firewall is off'], [265, 'queue1', 'Filteringnone of its rules is on: only its policies apply', 'Not activethe rule is switched off'],
      [227, 'cms1', `Unknown${FAULT}`, 'Unknownthe firewall of node2 cannot apply its files'],
      [248, 'stock1', 'Filtering', 'Not activethere is no security group named monitoring-agents'],
      [224, 'files1', 'Filtering on 1 of 2 NICsnot on net1: no firewall flag', 'Active'],
    ]
    for (const [vmid, name, state, rule] of cases) {
      await page.goto('/c/acme-lab/network')
      await expect(guestRow(page, vmid).getByRole('cell').last()).toHaveText(state)
      await guestRow(page, vmid).getByRole('link', { name, exact: true }).click()
      await expect(page).toHaveURL(new RegExp(`/guests/${vmid}/firewall$`))
      await expect(page.getByTestId('vm-tabs').locator('[data-tab=firewall]')).toHaveAttribute('aria-current', 'page')
      await expect(page.getByTestId('fw-guest-status')).toContainText(state)
      await expect(statusOf(ruleIn(page.getByTestId('fw-guest-rules'), 0))).toHaveText(rule)
    }
    await expect(statusOf(ruleIn(page.getByTestId('fw-guest-rules'), 1))).toHaveText('Not activenet1 does not have the firewall flag')
    await expect(page.locator('[data-nic=net1]')).toContainText('Never filtered')
    await page.goto('/c/acme-lab/guests/251/firewall')
    await expect(page.getByTestId('fw-guest-aliases')).toContainText('balancer')
    await expect(page.getByTestId('fw-guest-ipsets')).toContainText('ipfilter-net0')
    await expect(page.locator('[data-option=policy_out]')).toContainText("Proxmox's default")
    await page.goto('/c/acme-lab/guests/210/firewall')
    await expect(page.getByTestId('fw-guest-rules')).toContainText('No firewall rules are configured for this guest.')
  })

  test('the node page: backend, services, options, its rules, the cluster rules as they apply there', async ({ page }) => {
    await page.goto('/c/acme-lab/nodes/node5')
    const s = page.getByTestId('node-firewall')
    await expect(s.getByTestId('fw-node-status')).toContainText('Not filteringthe firewall of node5 is off')
    await expect(s.getByTestId('fw-node-status')).toContainText('pve-firewall: running')
    await expect(statusOf(ruleIn(s.getByTestId('fw-node-own'), 0))).toHaveText('Not activethe firewall of node5 is off')
    await expect(statusOf(ruleIn(s.getByTestId('fw-node-cluster'), 0))).toHaveText('Not activethe firewall of node5 is off')
    await page.goto('/c/acme-lab/nodes/node2')
    await expect(s.getByTestId('fw-node-own')).toContainText('No firewall rules are configured on this node.')
    await expect(statusOf(ruleIn(s.getByTestId('fw-node-cluster'), 2))).toHaveText('Unknownthe firewall of node2 cannot apply its files')
    await expect(s.getByTestId('fw-node-status')).toContainText(FAULT)
    await page.goto('/c/acme-lab/nodes/node1')
    await expect(statusOf(ruleIn(s.getByTestId('fw-node-cluster'), 2))).toHaveText('Not activeneeds the nftables firewall on node1')
  })

  test('nothing here can change anything: no form, and every button but the filter is off and says why', async ({ page }) => {
    for (const [path, scope] of [['network', 'network-page'], ['guests/251/firewall', 'vm-firewall'], ['nodes/node1', 'node-firewall']]) {
      await page.goto(`/c/acme-lab/${path}`)
      await expect(page.getByTestId(scope).getByTestId('fw-rule').first()).toBeVisible()
      await expect(page.getByTestId(scope).locator('input, select, textarea, form')).toHaveCount(0)
      if (scope === 'node-firewall') await expect(page.getByTestId(scope).getByRole('button')).toHaveText([/^Not active only/])
    }
    // the cluster's objects have the controls of phase 3, its own rules and its firewall those of phase 4, all off here
    await page.goto('/c/acme-lab/network')
    const net = page.getByTestId('network-page')
    await expect(net.getByTestId('fw-blocked')).toContainText('Fix:')
    await expect(net.getByRole('button', { name: /actions$/ }).first()).toBeVisible()
    const offs = await net.getByRole('button').evaluateAll((all) => all.map((b) => [b.getAttribute('aria-label') ?? b.textContent.trim(), b.getAttribute('aria-disabled'), b.getAttribute('aria-describedby')]))
    const [filter] = offs.splice(offs.findIndex(([name]) => name === 'Not active only (5)'), 1)
    expect(filter).toEqual(['Not active only (5)', null, null])
    expect(offs.map(([name]) => name)).toEqual(['Cluster: actions', 'Add rule', ...[0, 1, 2, 3, 4].map((n) => `Rule ${n} of the cluster: actions`), 'Add security group', 'Security group backup-clients: actions', 'Add rule', 'Rule 0 of backup-clients: actions',
      'Security group webservers: actions', 'Add rule', ...[0, 1, 2].map((n) => `Rule ${n} of webservers: actions`), 'Add alias', 'Alias monitoring: actions', 'Alias office: actions',
      'Add IP set', 'IP set management: actions', ...['10.20.9.0/24', '10.20.0.0/24', '10.20.0.99', 'dc/old-office'].map((e) => `Entry ${e} of management: actions`), expect.stringMatching(/^IP set .*: actions$/)])
    for (const b of offs) expect(b.slice(1)).toEqual(['true', 'fw-blocked'])
    await net.getByTestId('fw-add-group').click({ force: true })
    await expect(page.getByRole('dialog')).toHaveCount(0)
    // the guest's tab has the controls of phase 2: with nothing to change they are all off, each with the row that says why
    await page.goto('/c/acme-lab/guests/251/firewall')
    const tab = page.getByTestId('vm-firewall')
    await expect(tab.getByRole('button', { name: /actions$/ }).first()).toBeVisible()
    const names = await tab.getByRole('button').evaluateAll((all) => all.map((b) => b.getAttribute('aria-label') ?? b.textContent.trim()))
    expect(names).toEqual(['Not active only (0)', 'Add rule', 'Rule 0: actions', 'Rule 1: actions', 'Edit options', 'Add alias', 'Alias balancer: actions', 'Add IP set', 'IP set ipfilter-net0: actions', expect.stringMatching(/^Entry .* of ipfilter-net0: actions$/)])
    for (const name of names.slice(1)) {
      const b = tab.getByRole('button', { name, exact: true })
      await expect(b).toHaveAttribute('aria-disabled', 'true')
      await expect(b).toHaveAccessibleDescription(/Prototype data: there is no cluster to change/)
      await b.click({ force: true })
    }
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page.getByRole('menu')).toHaveCount(0)
    await expect(tab.locator('input, select, textarea, form')).toHaveCount(0)
  })

  for (const theme of ['light', 'dark']) {
    test(`accessible, and no page wider than its window: ${theme}`, async ({ page }) => {
      await setTheme(page, theme)
      for (const [path, ready] of [['network', 'fw-guests'], ['guests/224/firewall', 'fw-nics'], ['nodes/node5', 'fw-node-cluster']]) {
        await page.setViewportSize({ width: 1440, height: 1000 })
        await page.goto(`/c/acme-lab/${path}`)
        await expect(page.getByTestId(ready)).toBeVisible()
        await noAxe(page)
        for (const width of [320, 390, 768, 1024, 1920]) {
          await page.setViewportSize({ width, height: 844 })
          // the action bar folds its buttons once it has measured itself, a frame or two after the resize: the page has to end within the window
          await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), { message: `${path} ${width}` }).toBeLessThanOrEqual(0)
        }
      }
    })
  }

  test('on a phone the chip stands next to the rule number; from the medium width the Status column stays in sight', async ({ page }) => {
    await page.goto('/c/acme-lab/network')
    const row = ruleIn(page.getByTestId('fw-cluster-rules'), 4)
    await page.setViewportSize({ width: 390, height: 844 })
    await row.scrollIntoViewIfNeeded()
    await expect(row.getByRole('rowheader').getByTestId('fw-chip')).toBeInViewport({ ratio: 1 })
    await page.setViewportSize({ width: 800, height: 844 })
    await row.scrollIntoViewIfNeeded()
    await expect(row.getByRole('rowheader').getByTestId('fw-chip')).toBeHidden()
    await expect(statusOf(row).getByTestId('fw-chip')).toBeInViewport({ ratio: 1 })
  })
})

test.describe('the pve build', () => {
  test.use({ baseURL: LIVE })

  test('lab2: the cluster firewall is off, and the page says that no rule filters', async ({ page }) => {
    await serve(page, load('lab2'), { cid: 'lab2' })
    await page.goto('/c/lab2/network')
    await expect(page.getByTestId('fw-cluster-off')).toHaveText('The cluster firewall is off. No rule on this page filters anything.')
    await expect(page.getByTestId('fw-cluster-rules')).not.toContainText('apply to the nodes')
    await expect(page.locator('[data-testid=fw-rule][data-active=true]')).toHaveCount(0)
    await expect(guestRow(page, 201)).toContainText('the cluster firewall is off')
    await expect(page.getByTestId('fw-alias-list')).toContainText('No aliases are configured.')
    await expect(guestRow(page, 201).getByRole('link', { name: 'runner1' })).toHaveAttribute('href', '/c/lab2/guests/201/firewall')
  })

  test('the mock API answers the three routes of both clusters itself', async ({ page }) => {
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/__mock/clusters?set=two')
    await page.goto('/c/acme-lab/network')
    await expect(level(page, 'guests')).toContainText('Guests (5 of 27 filtering, 1 unknown)')
    await page.goto('/c/lab2/network')
    await expect(page.getByTestId('fw-cluster-off')).toBeVisible()
    await expect(guestRow(page, 201).getByRole('cell').last()).toContainText('the cluster firewall is off')
    await page.goto('/c/lab2/guests/201/firewall')
    await expect(page.getByTestId('fw-guest-status')).toContainText('the cluster firewall is off')
    const status = (path) => page.evaluate((p) => fetch(p).then((r) => r.status), `/api/v1/clusters/${path}`)
    expect(await status('acme-lab/vms/node2/251/firewall')).toBe(404)  // web1 is on node1
    await page.goto('/__mock/mode?m=unreachable')
    expect(await status('acme-lab/firewall')).toBe(503)
  })

  test('R3: the cluster firewall was switched between the two answers: the guests\' part says that it is older, and nothing in it is green', async ({ page }) => {
    for (const now of [false, true]) {
      const lab = load('acme-lab')
      if (now) lab.guests.guests = lab.guests.guests.map((g) => ({ ...g, state: 'cluster_off' }))
      else {
        lab.firewall.cluster.enabled = false
        lab.firewall.nodes = lab.firewall.nodes.map((n) => ({ ...n, state: 'cluster_off' }))
      }
      await serve(page, lab)
      await page.goto('/c/acme-lab/network')
      const part = page.getByTestId('fw-guest-list')
      await expect(page.getByTestId('fw-guests-older')).toContainText(`the cluster firewall was ${now ? 'off' : 'on'} when it was read, and is ${now ? 'on' : 'off'} now`)
      await expect(part.locator('[data-tone=good]')).toHaveCount(0)
      await expect(guestRow(page, 251).getByTestId('fw-chip')).toHaveText('Unknown')
      await expect(level(page, 'guests').getByTestId('fw-chip')).toHaveText('Unknown')
      await expect(page.getByTestId('fw-cluster-off')).toHaveCount(now ? 0 : 1)
      await expect(page.getByTestId('fw-older')).toHaveCount(0)
      await page.unrouteAll()
    }
  })

  test('a guest on a node with nftables whose files have no fault: "Filtering, not verified", in the list and on its page', async ({ page }) => {
    // the example's node2 has faults in its files, so its own cms1 says "Unknown" (the test of each guest case)
    await serve(page, healthy(load('acme-lab')))
    const unchecked = 'what the nftables firewall does with guests was not checked'
    await page.goto('/c/acme-lab/network')
    await expect(guestRow(page, 227).getByRole('cell').last()).toHaveText(`Filtering, not verified${unchecked}`)
    await expect(guestRow(page, 227).getByTestId('fw-chip')).toHaveAttribute('data-tone', 'unknown')
    await guestRow(page, 227).getByRole('link', { name: 'cms1', exact: true }).click()
    await expect(page.getByTestId('fw-guest-status')).toContainText(`Filtering, not verified${unchecked}`)
    await expect(statusOf(ruleIn(page.getByTestId('fw-guest-rules'), 0))).toHaveText(`Active, not verified${unchecked}`)
  })

  test('a guest whose own firewall is off on a node that cannot apply its files is off, not unknown', async ({ page }) => {
    const lab = load('acme-lab')
    const off = (g) => { const { state_detail: _fault, faults: _faults, ...x } = g; return { ...x, enabled: false, state: 'off' } } // as the API answers it
    await serve(page, { ...lab, guests: { ...lab.guests, guests: lab.guests.guests.map((g) => (g.vmid === 227 ? off(g) : g)) }, vms: { ...lab.vms, 227: off(lab.vms[227]) } })
    await page.goto('/c/acme-lab/network')
    await expect(guestRow(page, 227).getByRole('cell').last()).toHaveText('Not filteringguest firewall is off')
    await page.goto('/c/acme-lab/guests/227/firewall')
    await expect(page.getByTestId('fw-guest-status')).toContainText('Not filteringguest firewall is off')
  })

  test('R3: when it is the other answer that could not be read again, that one is the older', async ({ page }) => {
    await page.clock.install()
    const lab = healthy(load('acme-lab'))
    await serve(page, lab)
    const later = { firewall: false, guests: lab.guests }
    await page.route((u) => u.pathname.endsWith('/acme-lab/firewall'), (r) => (later.firewall ? r.fulfill({ status: 503, json: { error: 'cluster_unreachable' } }) : r.fallback()))
    await page.route((u) => u.pathname.endsWith('/acme-lab/firewall/guests'), (r) => r.fulfill({ json: { data: later.guests, fetched_at: Date.now() / 1000, stale: false } }))
    await page.goto('/c/acme-lab/network')
    await expect(level(page, 'cluster')).toContainText('Filtering on 4 of 5 nodes')
    later.firewall = true
    later.guests = { ...lab.guests, guests: lab.guests.guests.map((g) => ({ ...g, state: 'cluster_off' })) }
    await page.clock.runFor(65_000)
    await expect(page.getByTestId('fw-older')).toContainText('the cluster firewall was on when they were read, and is off now')
    await expect(page.getByTestId('fw-cluster-off')).toBeVisible()
    await expect(page.getByTestId('fw-tab').locator('[data-tone=good]')).toHaveCount(0)
    await expect(guestRow(page, 251)).toContainText('Not filteringthe cluster firewall is off')
    await expect(page.locator('[data-group=webservers]').getByTestId('fw-used-by')).toContainText('not known whether it filters there')
  })

  test('N1: a stale list of guests: the Levels row says so with the time, is not green, and is again once the list is read', async ({ page }) => {
    await page.clock.install()
    const lab = healthy(load('acme-lab'))
    await serve(page, lab)
    const list = { stale: true }
    await page.route((u) => u.pathname.endsWith('/acme-lab/firewall/guests'), (r) => r.fulfill({ json: { data: lab.guests, fetched_at: Date.UTC(2026, 9, 5, 10, 5) / 1000, stale: list.stale } }))
    await page.goto('/c/acme-lab/network')
    const chip = level(page, 'guests').getByTestId('fw-chip')
    await expect(chip).toHaveAttribute('data-tone', 'unknown')
    const notice = await page.getByTestId('fw-guest-list').getByTestId('fw-stale').innerText()
    expect(notice).toMatch(/This is the state of .*10:05/)
    await expect(level(page, 'guests').getByTestId('fw-why').first()).toHaveText(notice)
    await expect(level(page, 'cluster').getByTestId('fw-chip')).not.toHaveAttribute('data-tone', 'unknown')
    // no row of the old list is green either, and the name of the Levels row counts nothing
    await expect(level(page, 'guests').getByRole('rowheader')).toHaveText('Guests (the list is old)')
    const tones = () => page.getByTestId('fw-guest').getByTestId('fw-chip').evaluateAll((all) => [...new Set(all.map((c) => c.dataset.tone))])
    expect(await tones()).toEqual(['unknown'])
    await expect(guestRow(page, 251)).toContainText('the list of guests is old')
    list.stale = false
    await page.clock.runFor(65_000)
    await expect(level(page, 'guests').getByRole('rowheader')).toHaveText('Guests (6 of 27 filtering)')
    expect(await tones()).toContain('good')
    await expect(guestRow(page, 251)).not.toContainText('the list of guests is old')
    await expect(chip).toHaveAttribute('data-tone', 'good')
    await expect(level(page, 'guests')).not.toContainText('the state of')
  })

  test('revision 4: a VNet in "Used by", rules that are off, null for what is no flag', async ({ page }) => {
    const lab = load('acme-lab')
    const { firewall: d } = lab
    const [clients, web] = [d.groups.find((g) => g.group === 'backup-clients'), d.groups.find((g) => g.group === 'webservers')]
    clients.used_by = [{ level: 'cluster', node: null, vmid: null, vnet: null, pos: 3, active: false }]
    clients.rules = clients.rules.map((r) => ({ ...r, why: ['group_refs_off'] }))
    web.used_by = [{ level: 'vnet', node: null, vmid: null, vnet: 'web', pos: 0, active: false }]
    web.used_by_partial = true
    web.rules = web.rules.map((r) => ({ ...r, active: false, why: ['unknown'] }))
    d.errors = [err('cluster.vnets/office', null, null, 'pve_error')]
    Object.assign(d.cluster.rules[0], { enable: null, active: false, why: ['unknown'], applies: d.nodes.map((n) => ({ node: n.node, active: false, why: ['unknown'] })) })
    d.ipsets[0].entries[0].nomatch = null
    await serve(page, lab)
    await page.goto('/c/acme-lab/network')
    const group = (g) => page.locator(`[data-testid=fw-group][data-group="${g}"]`)
    await expect(statusOf(ruleIn(group('backup-clients'), 0))).toHaveText('Not activeno active rule uses this group')
    await expect(group('backup-clients').getByTestId('fw-used-by')).toHaveText('Used by: the cluster rules (rule 3, which does not filter there)')
    await expect(group('webservers').getByTestId('fw-used-by')).toContainText('the firewall of VNet web (rule 0, not known whether it filters there)')
    await expect(group('webservers').getByTestId('fw-used-by-partial')).toContainText('the firewall rules of VNet office')
    await expect(page.getByTestId('fw-error')).toHaveText('the firewall rules of VNet office: Proxmox answered with an error or a value that makes no sense')
    const odd = ruleIn(page.getByTestId('fw-cluster-rules'), 0)
    await expect(odd.getByRole('cell').first()).toHaveText('Unknown')
    await expect(statusOf(odd)).toContainText("Unknownunknown on node1, node2, node3, node4 and node5: Proxmox's value for whether this rule is on makes no sense")
    await expect(level(page, 'cluster')).toContainText('3 / 5not known of 1 whether it is on')
    const entry = page.locator(`[data-set="${d.ipsets[0].name}"]`).first()
    await expect(entry).toContainText('UnknownProxmox\'s value for nomatch makes no sense')
    await expect(entry).not.toContainText('In the set')
  })

  test('R5: the Network page says that an answer without data could not be read', async ({ page }) => {
    await serve(page, { firewall: null, guests: null, vms: {} })
    await page.goto('/c/acme-lab/network')
    await expect(page.getByTestId('fw-failed')).toContainText('could not be read: Unexpected answer from overvisor-api')
  })

  test('off without a single rule: no such line', async ({ page }) => {
    const { firewall: d, guests } = load('lab2')
    const none = { ...d, cluster: { ...d.cluster, rules: [] }, groups: [], ipsets: [], nodes: d.nodes.map((n) => ({ ...n, rules: [] })) }
    await serve(page, { firewall: none, guests: { ...guests, guests: guests.guests.map((g) => ({ ...g, rules: 0, rules_on: 0 })) } }, { cid: 'lab2' })
    await page.goto('/c/lab2/network')
    await expect(page.getByTestId('fw-cluster-rules')).toContainText('No cluster rules are configured.')
    await expect(page.getByTestId('fw-groups')).toContainText('No security groups are configured.')
    await expect(page.getByTestId('fw-cluster-off')).toHaveCount(0)
  })

  test('parts that could not be read are unknown, with part and reason; never off, empty or not used', async ({ page }) => {
    const { firewall: d, guests: g, vms } = load('acme-lab')
    const errors = [err('node', 'node4', null, 'unreachable'), err('guest.rules', 'node1', 291, 'not_permitted'), err('guest.options', 'node1', 291, 'not_permitted'), err('cluster.aliases'), err('cluster.ipsets/printers')]
    d.errors = errors
    d.aliases = null
    d.ipsets.find((s) => s.name === 'printers').entries = null
    d.ipsets[0].entries.push({ cidr: 'dc/old-office', nomatch: false, comment: null, errors: { cidr: 'no such alias' } })
    d.nodes = d.nodes.map((n) => (n.node === 'node4' ? { ...n, online: false, options: null, host_enabled: null, backend: null, services: null, state: 'unknown', rules: null } : n))
    d.cluster.rules[0].applies[3] = { node: 'node4', active: false, why: ['unknown'] }
    d.groups = d.groups.map((x) => ({ ...x, used_by_partial: true }))
    const unused = d.groups.find((x) => x.group === 'backup-clients')
    unused.rules = unused.rules.map((r) => ({ ...r, why: ['unknown'] }))
    g.errors = errors.slice(0, 3)
    g.guests = g.guests.map((x) => (x.vmid === 291 ? { ...x, enabled: null, rules: null, rules_on: null, state: 'unknown' } : x))
    await serve(page, { firewall: d, guests: g, vms })
    await page.goto('/c/acme-lab/network')
    const list = page.getByTestId('fw-errors')
    await expect(list.getByTestId('fw-error')).toHaveCount(5)
    await expect(list).toContainText('everything of node4: the node is offline')
    await expect(list).toContainText('the rules of license1: Proxmox does not permit it')
    await expect(list.getByRole('link', { name: 'license1' }).first()).toHaveAttribute('href', '/c/acme-lab/guests/291/firewall')
    await expect(level(page, 'node/node4').getByRole('cell')).toHaveText(['Unknown', /^Unknown.*the node is offline/, 'Unknown', 'Unknown', "the cluster's", "the cluster's", '—'])
    await expect(guestRow(page, 291)).toContainText('Unknown')
    await expect(guestRow(page, 291)).not.toContainText('Not filtering')
    await expect(page.getByTestId('fw-alias-list')).toContainText('The aliases could not be read: the aliases (no answer in time)')
    await expect(page.getByTestId('fw-alias-list')).not.toContainText('No aliases')
    await expect(page.locator('[data-set=printers]')).toContainText('The entries could not be read')
    await expect(page.locator('[data-set=management]').last()).toContainText('Blocks every change on node2Proxmox reports an error: cidr: no such alias')
    const group = page.locator('[data-testid=fw-group][data-group="backup-clients"]')
    await expect(group.getByTestId('fw-used-by')).toContainText('Not known')
    await expect(group).not.toContainText('not used')
    await expect(page.locator('[data-testid=fw-group][data-group=webservers]').getByTestId('fw-used-by-partial')).toContainText('There may be more')
    await page.getByTestId('fw-inactive-only').click()
    await expect(group.getByTestId('fw-hidden-unknown')).toHaveText('1 rule whose status is unknown is hidden.')
  })

  test('no list of nodes, rules, groups, IP sets or guests: null is never shown as empty (applies null and [])', async ({ page }) => {
    for (const applies of [null, []]) {
      const { firewall: d } = load('acme-lab')
      const errors = [err('nodes', null, null, 'unreachable'), err('cluster.groups'), err('cluster.ipsets', null, null, 'pve_error'), err('guests')]
      const rules = d.cluster.rules.map((r) => (r.enable && !r.errors ? { ...r, active: false, why: ['unknown'], applies } : { ...r, applies }))
      await serve(page, { firewall: { ...d, cluster: { ...d.cluster, rules }, nodes: null, groups: null, ipsets: null, errors }, guests: { guests: null, errors: [err('guests')] }, vms: {} })
      await page.goto('/c/acme-lab/network')
      await expect(page.getByTestId('fw-not-read')).toHaveCount(4)
      await expect(statusOf(ruleIn(page.getByTestId('fw-cluster-rules'), 0))).toHaveText('Unknowncould not be read: the list of nodes (no answer)')
      await expect(statusOf(ruleIn(page.getByTestId('fw-cluster-rules'), 3))).toContainText('Not active')
      await expect(level(page, 'nodes')).toContainText('Unknown')
      await expect(page.getByTestId('fw-tab')).not.toContainText('are configured.')
      await page.unrouteAll()
    }
  })

  test('loading, the whole answer refused, the guests refused, an old answer', async ({ page }) => {
    const lab = load('acme-lab')
    await serve(page, { ...lab, firewall: 502 })
    let go
    const gate = new Promise((r) => { go = r })
    await page.route((u) => u.pathname.endsWith('/acme-lab/firewall'), async (r) => { await gate; await r.fallback() })
    await page.goto('/c/acme-lab/network')
    await expect(page.getByTestId('fw-loading')).toHaveText('Reading the firewall…')
    go()
    await expect(page.getByTestId('fw-failed')).toContainText('could not be read: Proxmox answered with an error (500)')
    await expect(page.getByTestId('fw-failed')).toContainText('this does not mean that it is off')
    await page.unrouteAll()
    await serve(page, { ...lab, guests: 502 }, { stale: true })
    await page.goto('/c/acme-lab/network')
    await expect(page.getByTestId('fw-stale')).toContainText(['This is the state of', 'This is the state of']) // the page's, and that of Access to nodes, which is read apart
    await expect(page.getByTestId('fw-access').getByTestId('fw-stale')).toHaveCount(1)
    await expect(level(page, 'guests')).toContainText('could not be read')
    await expect(page.getByTestId('fw-guest-list').getByTestId('fw-failed')).toBeVisible()
  })

  test('a guest whose firewall could not be read, and one whose answer failed', async ({ page }) => {
    const lab = load('acme-lab')
    lab.vms[251] = { ...lab.vms[251], options: null, enabled: null, rules: null, nics: null, aliases: null, ipsets: null, groups: null, state: 'unknown',
      errors: ['config', 'options', 'rules', 'aliases', 'ipsets'].map((s) => err(`guest.${s}`, 'node1', 251)) }
    lab.vms[205] = 502
    await serve(page, lab)
    await page.goto('/c/acme-lab/guests/251/firewall')
    await expect(page.getByTestId('fw-guest-status')).toContainText('Unknown')
    await expect(page.getByTestId('fw-not-read')).toHaveCount(5)
    await expect(page.getByTestId('vm-firewall')).not.toContainText('configured for this guest')
    await expect(page.getByTestId('vm-firewall')).not.toContainText('has no NIC')
    await page.goto('/c/acme-lab/guests/205/firewall')
    await expect(page.getByTestId('fw-failed')).toContainText('The firewall of db1 could not be read')
  })

  test('a container has the tab too', async ({ page }) => {
    const lab = load('acme-lab')
    await serve(page, lab)
    const lxc = (rows) => rows.map((r) => (r.vmid === 251 ? { ...r, type: 'lxc', id: 'lxc/251' } : r))
    await page.route((u) => u.pathname.endsWith('/cluster/resources'), async (r) => { const res = await r.fetch(); const b = await res.json(); await r.fulfill({ json: { ...b, data: lxc(b.data) } }) })
    await page.route((u) => u.pathname.endsWith('/live'), async (r) => { const res = await r.fetch(); const b = await res.json(); await r.fulfill({ json: { ...b, data: { ...b.data, cluster_resources: lxc(b.data.cluster_resources) } } }) })
    await page.goto('/c/acme-lab/guests/251/firewall')
    await expect(page.getByTestId('vm-tabs').getByRole('link')).toHaveText([/Overview/, /Resources/, /Snapshots/, /Backups/, /Firewall/, /Activity/])
    await expect(page.getByTestId('fw-guest-status')).toContainText('Filtering')
  })

  test('the node section when its rules, or the whole answer, could not be read', async ({ page }) => {
    const lab = load('acme-lab')
    const errors = [err('node.rules', 'node1')]
    await serve(page, { ...lab, firewall: { ...lab.firewall, errors, nodes: lab.firewall.nodes.map((n) => (n.node === 'node1' ? { ...n, rules: null, state: 'unknown' } : n)) } })
    await page.goto('/c/acme-lab/nodes/node1')
    await expect(page.getByTestId('fw-node-own')).toContainText('could not be read: the rules of node1 (no answer in time)')
    await expect(page.getByTestId('fw-node-status')).toContainText('Unknown')
    await page.unrouteAll()
    await serve(page, { ...lab, firewall: 502 })
    await page.goto('/c/acme-lab/nodes/node1')
    await expect(page.getByTestId('node-firewall').getByTestId('fw-failed')).toBeVisible()
  })

  test('the top bar with a 40-letter name: as high as with a short one at every width, one row from 1920 px, the name cut and in its title', async ({ page }) => {
    const LONG = 'Bartholomew Featherstonehaugh-Cholmondel'
    expect(LONG).toHaveLength(40)
    const seen = {}
    for (const name of ['Al', 'Acme Admin', LONG]) {
      await page.goto('/__mock/session?role=admin')
      await page.unrouteAll()
      await page.route('**/api/v1/**/me', async (r) => { const res = await r.fetch(); await r.fulfill({ response: res, json: { ...(await res.json()), name } }) })
      await page.goto('/c/acme-lab/guests')
      await expect(page.getByTestId('live-status')).toContainText('Live')
      const label = page.getByTestId('whoami-name')
      await expect(label).toHaveText(name)
      await expect(label).toHaveAttribute('title', name)
      seen[name] = {}
      for (let width = 1280; width <= 2200; width += 40) {
        await page.setViewportSize({ width, height: 800 })
        const at = await page.getByRole('banner').evaluate((el) => ({ height: el.offsetHeight, wide: document.documentElement.scrollWidth - document.documentElement.clientWidth }))
        expect(at.wide, `${name} ${width}`).toBeLessThanOrEqual(0)
        seen[name][width] = at.height
        if (width >= 1920) expect(at.height, `${name} ${width}`).toBeLessThan(60)
        else expect(at.height, `${name} ${width}`).toBeLessThan(100)
      }
      await page.setViewportSize({ width: 1920, height: 800 })
      const cut = await label.evaluate((el) => ({ cut: el.scrollWidth > el.clientWidth, style: getComputedStyle(el).textOverflow, width: el.clientWidth }))
      expect(cut, name).toMatchObject({ cut: name === LONG, style: 'ellipsis' })
      expect(cut.width, name).toBeGreaterThan(name === LONG ? 60 : 10)
      for (const width of [320, 390, 768]) {
        await page.setViewportSize({ width, height: 800 })
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${name} ${width}`).toBeLessThanOrEqual(0)
      }
    }
    expect(seen[LONG]).toEqual(seen['Acme Admin'])
    expect(seen.Al).toEqual(seen['Acme Admin'])
  })

  test('the top bar is one row at 1920 px on the Network page too', async ({ page }) => {
    await serve(page, load('acme-lab'), { role: 'admin' })
    await page.setViewportSize({ width: 1920, height: 800 })
    await page.goto('/c/acme-lab/network')
    await expect(page.getByTestId('live-status')).toContainText('Live')
    expect(await page.getByRole('banner').evaluate((el) => el.offsetHeight)).toBeLessThan(60)
  })
})

test.describe('nodes that load nothing any more', () => {
  test.use({ baseURL: LIVE })
  const REASON = 'it has the port 08080, which iptables refuses: it reads a number with a 0 in front as octal, and that has no 8 or 9'
  test('the rule, the nodes and the blacklist say so', async ({ page }) => {
    await serve(page, load('held'))
    await page.goto('/c/acme-lab/network')
    const web = page.locator('[data-testid=fw-group][data-group=webservers]')
    await expect(statusOf(ruleIn(web, 2))).toHaveText(`Blocks every change on node1 and node5${REASON}`)
    await expect(statusOf(ruleIn(page.locator('[data-testid=fw-node-rules][data-node=node3]'), 0))).toHaveText('Blocks every change on node3it has more than 15 ports, which iptables refuses (a range counts as two)')
    for (const n of ['node1', 'node3', 'node5']) await expect(level(page, `node/${n}`).getByRole('cell').nth(1)).toContainText("Not up to datethis node's firewall cannot apply its files: rule ")
    for (const n of ['node2', 'node4']) await expect(level(page, `node/${n}`).getByRole('cell').nth(1)).toHaveText('Filtering')
    for (const n of ['node1', 'node3', 'node5']) await expect(page.locator(`[data-testid=fw-door-row][data-node=${n}] [data-check=console]`)).toContainText('cannot apply its files')
    await expect(page.locator('[data-testid=fw-door-row][data-node=node2] [data-check=console]')).not.toContainText('cannot apply')
    await expect(page.getByTestId('fw-ipsets').getByTestId('fw-itself')).toHaveText(['Has no effect on node2its nftables firewall does not use it'])
    await noAxe(page)
    await page.getByTestId('fw-inactive-only').click()
    await expect(ruleIn(web, 2)).toBeVisible()
    await expect(ruleIn(web, 0)).toHaveCount(0)
  })
  test('the page of the node', async ({ page }) => {
    await serve(page, load('held'))
    await page.goto('/c/acme-lab/nodes/node3')
    await expect(page.getByTestId('fw-node-status')).toContainText('Not up to date')
    await expect(statusOf(ruleIn(page.getByTestId('fw-node-own'), 0))).toContainText('Blocks every change on node3')
    await expect(statusOf(ruleIn(page.getByTestId('fw-node-cluster'), 0))).toHaveText('Unknownthe firewall of node3 cannot apply its files')
  })
  test("a guest's own rule", async ({ page }) => {
    const lab = load('held')
    const web1 = lab.vms[251]
    const own = { ...web1.faults[0], level: 'guest', name: 251, pos: 1 }
    await serve(page, { ...lab, vms: { ...lab.vms, 251: { ...web1, faults: [own] } } })
    await page.goto('/c/acme-lab/guests/251/firewall')
    await expect(statusOf(ruleIn(page.getByTestId('fw-guest-rules'), 1))).toHaveText(`Blocks every change on node1${REASON}`)
    await expect(statusOf(ruleIn(page.getByTestId('fw-guest-rules'), 0))).toContainText('Unknown')
  })
  for (const theme of ['light', 'dark']) {
    test(`screenshots ${theme}`, async ({ page }) => {
      test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
      await setTheme(page, theme)
      await serve(page, load('held'))
      for (const [path, ready, name, width] of [['network', 'fw-guests', 'held', 1920], ['network', 'fw-guests', 'held-phone', 390], ['nodes/node3', 'fw-node-cluster', 'held-node', 1920]]) {
        await page.setViewportSize({ width, height: 1080 })
        await page.goto(`/c/acme-lab/${path}`)
        await expect(page.getByTestId(ready)).toBeVisible()
        await expect(page.getByTestId('fw-pending')).toHaveCount(0)
        await page.mouse.move(0, 0)
        await page.screenshot({ path: `docs/screenshots/firewall-${name}-${theme}.png`, fullPage: true })
      }
    })
  }
})

for (const theme of ['light', 'dark']) {
  test(`screenshots ${theme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    await setTheme(page, theme)
    const shot = async (path, ready, name, width = 1920) => {
      await page.setViewportSize({ width, height: 1080 })
      await page.goto(path)
      await expect(page.getByTestId(ready)).toBeVisible()
      await expect(page.getByTestId('fw-pending')).toHaveCount(0)
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `docs/screenshots/firewall-${name}-${theme}.png`, fullPage: true })
    }
    await shot('/c/acme-lab/network', 'fw-guests', 'network')
    await shot('/c/acme-lab/network', 'fw-guests', 'network-phone', 390)
    await shot('/c/acme-lab/guests/224/firewall', 'fw-nics', 'guest')
    await shot('/c/acme-lab/nodes/node5', 'fw-node-cluster', 'node')
  })
}
test.describe('screenshots of the cluster whose firewall is off', () => {
  test.use({ baseURL: LIVE, viewport: { width: 1920, height: 1080 } })
  for (const theme of ['light', 'dark']) {
    test(theme, async ({ page }) => {
      test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
      await setTheme(page, theme)
      await serve(page, load('lab2'), { cid: 'lab2' })
      await page.goto('/c/lab2/network')
      await expect(page.getByTestId('fw-guests')).toBeVisible()
      await expect(page.getByTestId('fw-blocked')).toBeVisible()
      await page.screenshot({ path: `docs/screenshots/firewall-off-${theme}.png`, fullPage: true })
    })
  }
})
