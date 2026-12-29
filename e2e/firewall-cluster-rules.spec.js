// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: changing the cluster's own rules, `policy_in` and its firewall as a whole on Network → Firewall, the table "Access to nodes" and the check after a
// change, in the pve build against the mock API (e2e/mock-fw04.mjs answers as api/tests/test_fw04_contract.py says). What reached "Proxmox" is the mock's list of writes.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const NET = '/c/acme-lab/network'
const API = '/api/v1/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const get = async (page, tail = '') => (await (await page.request.get(`${API}${tail}`)).json()).data
async function start(page, { role = 'admin', guard = 'ok', lab = 'shared', more = [], state = null, path = NET } = {}) {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, `lab=${lab}&guard=${guard}`)
  if (state) await hook(page, `state=${encodeURIComponent(JSON.stringify(state))}`)
  for (const q of more) await hook(page, q)
  await page.goto(path)
  await expect(page.getByTestId('network-page')).toBeVisible()
  if (path !== NET) return
  await expect(page.getByTestId('fw-tab')).toBeVisible()
  await expect(page.getByTestId('fw-pending')).toHaveCount(0)
  await expect(page.getByTestId('fw-doors-pending')).toHaveCount(0)
}
const dialog = (page) => page.getByRole('dialog')
const submit = (page) => page.getByTestId('fw-submit')
const fact = (page, key) => page.getByTestId('fw-facts').locator(`tr[data-fact="${key}"]`)
const control = (page, name) => page.getByRole('button', { name: `${name}: actions`, exact: true })
async function pick(page, menu, action) {
  await control(page, menu).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const saved = async (page) => { await ready(page); await submit(page).click(); await expect(dialog(page)).toHaveCount(0) }
const add = (page) => page.getByTestId('fw-add-cluster-rule').click()
const head = (page) => page.getByTestId('fw-watch-head')
const here = (page, id) => page.getByTestId(id).getByTestId('fw-watch-here')
const door = (page, node, check, table = 'fw-doors') => page.getByTestId(table).locator(`tr[data-node="${node}"] td[data-check="${check}"]`)
const cut = async (r) => { await r.fetch(); await r.abort() } // saved, and the connection is lost
const noAxe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
const COMMANDS = ['systemctl stop pve-firewall proxmox-firewall', 'pvecm expected 1', 'systemctl start pve-firewall proxmox-firewall']
const RULE = { type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: null, source: null, dest: null, sport: null, dport: null, iface: null, log: null, comment: null }
const SHUT = { clusterRules: [{ type: 'in', action: 'DROP', enable: true, proto: 'tcp', dport: '22', source: '10.20.9.0/28' }, { type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH', source: '+dc/management' }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '8006', source: 'dc/office' }] }

test.describe('Access to nodes', () => {
  test('one row per node, one column per check, all open', async ({ page }) => {
    await start(page)
    const table = page.getByTestId('fw-doors')
    await expect(table.locator('thead th')).toHaveText(['Node', 'Overvisor', 'Admins, web', 'Admins, SSH', 'Other nodes, web', 'Other nodes, SSH', 'Migration', 'Corosync', 'Storage it serves', 'Outbound', 'Overvisor\'s guest'])
    await expect(table.getByTestId('fw-door-row')).toHaveCount(5)
    await expect(table.getByTestId('fw-chip').filter({ hasText: 'OK' })).toHaveCount(50)
    await expect(table.getByTestId('fw-why')).toHaveCount(0)
    await expect(table.locator('[data-tone="bad"]')).toHaveCount(0)
  })
  test('a closed door is red, with the rule that closes it and the way out; what is not known is not red', async ({ page }) => {
    await start(page, { state: SHUT })
    await expect(door(page, 'node1', 'admin_ssh').getByTestId('fw-chip')).toHaveAttribute('data-tone', 'bad')
    await expect(door(page, 'node1', 'admin_ssh')).toContainText('rule 0 of the cluster')
    await expect(door(page, 'node1', 'admin_ssh')).toContainText('Add the rule IN ACCEPT -p tcp -dport 22')
    await expect(door(page, 'node5', 'admin_ssh')).toHaveText('OK')
    await start(page, { lab: 'acme', guard: 'unset' })
    await expect(door(page, 'node2', 'peers_ssh').getByTestId('fw-chip')).toHaveAttribute('data-tone', 'unknown')
    await expect(page.getByTestId('fw-doors').locator('[data-tone="bad"]')).toHaveCount(0)
    await expect(door(page, 'node2', 'peers_ssh')).toContainText('The same as under "Overvisor"')
  })
  test('storage that a node serves to the others: without a rule for it the firewall is not turned on', async ({ page }) => {
    await start(page, { more: ['serves=node3', 'migration=insecure'] })
    await expect(door(page, 'node3', 'served').getByTestId('fw-chip')).toHaveAttribute('data-tone', 'bad')
    await expect(door(page, 'node3', 'served')).toContainText('The NFS storage nas3, which node3 serves to node1, node2, node4, node5.')
    await expect(door(page, 'node3', 'served')).toContainText('Add the rule IN ACCEPT -p tcp -dport 2049 for these sources.')
    await expect(door(page, 'node1', 'served')).toHaveText('OK')
    await expect(door(page, 'node1', 'peers_migration')).toHaveText('OK') // Proxmox's own rule
    await noAxe(page)
    await hook(page, 'enabled=off')
    await page.reload()
    await pick(page, 'Cluster', 'enable')
    await expect(door(page, 'node3', 'served', 'fw-doors-after')).toContainText('Blocked')
    await expect(page.getByTestId('fw-refusal')).toContainText('Lockout guard: storage that the node serves to the others')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
  })
  test('a check that is not known here has its plain name', async ({ page }) => {
    await page.route('**/firewall/doors', async (r) => {
      const res = await r.fetch(), json = await res.json()
      json.data.live.push({ node: 'node2', check: 'new_check', link: null, verdict: 'blocked', by: null, detail: 'Something new.' })
      await r.fulfill({ response: res, json })
    })
    await start(page)
    await expect(page.getByTestId('fw-doors').locator('thead th').last()).toHaveText('new_check')
    await expect(door(page, 'node2', 'new_check')).toHaveText('BlockedSomething new.')
    await expect(door(page, 'node1', 'new_check')).toContainText('Unknown')
  })
  test('could not be read: that is said, and nothing but turning the firewall off is left', async ({ page }) => {
    await page.route(`**${API}/doors`, (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 595 } }))
    await page.route('**/clusters/acme-lab/firewall/doors', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 595 } }))
    await start(page)
    await expect(page.getByTestId('fw-access')).toContainText('What still reaches the nodes could not be read')
    await expect(page.getByTestId('fw-cluster-blocked')).toContainText('What still reaches the nodes could not be read')
    await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
    await control(page, 'Cluster').click()
    await expect(page.getByTestId('fw-do-policy')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-do-enable')).toHaveText('Turn off…')
    await page.getByTestId('fw-do-enable').click()
    await page.getByTestId('fw-confirm').fill('acme-lab') // the name comes from the cluster's own status then
    await saved(page)
    expect((await get(page)).cluster.enabled).toBe(false)
  })
})

// label, how to open the dialog, what to fill in, the write (method, path, body without digest), which digest, a line of the facts
const OPS = [
  ['rule_add', add, async (p) => { await p.getByTestId('fw-f-proto').selectOption('tcp'); await p.getByTestId('fw-f-dport').fill('9090'); await p.getByTestId('fw-f-source').selectOption('dc/office') }, 'POST', '/rules', { rule: { ...RULE, proto: 'tcp', dport: '9090', source: 'dc/office' } }, 'rules', ['dport', 'Dest. port—9090']],
  ['rule_add of a group', add, async (p) => { await p.getByTestId('fw-f-type').selectOption('group'); await p.getByTestId('fw-f-group').selectOption('webservers') }, 'POST', '/rules', { rule: { ...RULE, type: 'group', action: 'webservers' } }, 'rules', ['type', 'Type—Group']],
  ['rule_edit', (p) => pick(p, 'Rule 1 of the cluster', 'edit'), (p) => p.getByTestId('fw-f-comment').fill('Web'), 'PUT', '/rules/1', { rule: { ...RULE, proto: 'tcp', dport: '8006', source: 'dc/office', log: 'nolog', comment: 'Web' } }, 'rules', ['comment', 'CommentWeb interfaceWeb']],
  ['rule off', (p) => pick(p, 'Rule 1 of the cluster', 'toggle'), null, 'PUT', '/rules/1', { rule: { ...RULE, enable: false, proto: 'tcp', dport: '8006', source: 'dc/office', log: 'nolog', comment: 'Web interface' } }, 'rules', ['enable', 'OnYesNo']],
  ['rule_move', (p) => pick(p, 'Rule 1 of the cluster', 'up'), null, 'POST', '/rules/1/move', { to: 0 }, 'rules', ['to', 'Position10']],
  ['rule_delete', (p) => pick(p, 'Rule 3 of the cluster', 'delete'), null, 'DELETE', '/rules/3', {}, 'rules', ['rule', 'Rule 3In the listDeleted']],
  ['policy_in', (p) => pick(p, 'Cluster', 'policy'), (p) => p.getByTestId('fw-opt-policy_in').selectOption('REJECT'), 'PUT', '/options', { policy_in: 'REJECT' }, 'options', ['policy_in', 'Policy inDROPREJECT']],
  ['policy_in, not set', (p) => pick(p, 'Cluster', 'policy'), (p) => p.getByTestId('fw-opt-policy_in').selectOption(''), 'PUT', '/options', { policy_in: null }, 'options', ['policy_in', 'Policy inDROPDROP (default)']],
]
test.describe('every change', () => {
  for (const [label, open, fill, method, path, body, digest, [key, line]] of OPS) {
    test(`${label}: checked first, the facts, one write, and then the check of the nodes`, async ({ page }) => {
      await start(page)
      const f = await get(page)
      const digests = { rules: f.cluster.rules[0].digest, options: f.cluster.options.digest }
      const checks = []
      page.on('request', (r) => { if (r.url().endsWith('/firewall/check')) checks.push(r.postDataJSON()) })
      await open(page)
      await expect(dialog(page).getByRole('heading').first()).toContainText('cluster acme-lab')
      await fill?.(page)
      await expect(fact(page, key)).toHaveText(line)
      await expect(fact(page, 'doors')).toHaveText('Access to nodesOpen on 5 nodes')
      await expect(fact(page, 'untested')).toHaveText('Not tested afterwardsSSH to the nodes, the admins\' addresses, whether corosync gets in after a restart')
      await expect(fact(page, 'guests')).toHaveCount(0)
      await ready(page)
      expect(await writes(page)).toEqual([])
      expect(checks.at(-1)).toMatchObject({ digest: digests[digest], ...body })
      await saved(page)
      expect(await writes(page)).toEqual([{ method, path: `/firewall${path}`, body: { digest: digests[digest], ...body } }])
      await expect(head(page)).toContainText('Checking the last change')
      await expect(here(page, digest === 'rules' ? 'fw-cluster-rules' : 'fw-levels-h')).toContainText('Checking the last change')
    })
  }
  test('a rule of the cluster has no interface; a forward rule and one with an interface can only be moved and deleted', async ({ page }) => {
    await start(page, { state: { clusterRules: [{ type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH' }, { type: 'forward', action: 'ACCEPT', enable: true }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '9100', iface: 'vmbr0' }] } })
    await add(page)
    await expect(page.getByTestId('fw-f-type').locator('option')).toHaveText(['In', 'Out', 'Group'])
    await expect(page.getByTestId('fw-f-iface')).toHaveCount(0)
    await page.getByTestId('fw-cancel').click()
    for (const [pos, why] of [[1, 'Overvisor does not change this type'], [2, 'It has an interface']]) {
      await control(page, `Rule ${pos} of the cluster`).click()
      await expect(page.getByTestId('fw-do-edit')).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByRole('menu')).toContainText(why)
      await expect(page.getByTestId('fw-do-toggle')).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId('fw-do-up')).not.toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId('fw-do-delete')).not.toHaveAttribute('aria-disabled', 'true')
      await page.keyboard.press('Escape')
    }
  })
  test('one that would close a door is refused, with the nodes, the rule and the way out, and nothing is sent', async ({ page }) => {
    await start(page)
    await add(page)
    await page.getByTestId('fw-f-action').selectOption('DROP')
    await page.getByTestId('fw-f-proto').selectOption('tcp')
    await page.getByTestId('fw-f-dport').fill('22')
    const no = page.getByTestId('fw-refusal')
    await expect(no).toContainText('Lockout guard: admins to SSH')
    await expect(no).toContainText('Blocked Admins to SSH: node1, node2, node3, node4')
    await expect(no).toContainText('Blocked Other nodes to SSH: node1, node2, node3, node4')
    await expect(page.getByTestId('fw-refusal-why')).toContainText('rule 0 of the cluster')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await submit(page).click({ force: true })
    expect(await writes(page)).toEqual([])
  })
  test('while a door is shut only what opens it is let through', async ({ page }) => {
    await start(page, { state: SHUT })
    await pick(page, 'Rule 2 of the cluster', 'up')
    await expect(page.getByTestId('fw-refusal-fix')).toContainText('One is not open now either')
    await page.getByTestId('fw-cancel').click()
    await pick(page, 'Rule 0 of the cluster', 'delete')
    await saved(page)
    await expect(door(page, 'node1', 'admin_ssh')).toHaveText('OK')
  })
  test('an object that Proxmox uses on every node: the doors are in the facts, and its set of entries is where the check is shown', async ({ page }) => {
    await start(page)
    await pick(page, 'IP set management', 'add-entry')
    await page.getByTestId('fw-f-cidr-text').fill('10.20.7.0/24')
    await expect(fact(page, 'doors')).toHaveText('Access to nodesOpen on 5 nodes')
    await saved(page)
    await expect(here(page, 'fw-ipset-list')).toContainText('a new entry 10.20.7.0/24 of the IP set management')
  })
  test('an alias that a rule of the cluster names cannot be deleted', async ({ page }) => {
    await start(page)
    await control(page, 'Alias office').click()
    await expect(page.getByTestId('fw-do-edit')).not.toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-do-delete')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByRole('menu')).toContainText('Still used')
  })
})

test.describe('the firewall as a whole', () => {
  test('turn off: the name is typed, no check of the nodes after it', async ({ page }) => {
    await start(page)
    await pick(page, 'Cluster', 'enable')
    await expect(dialog(page).getByRole('heading').first()).toHaveText('Turn off the firewall: cluster acme-lab')
    await expect(fact(page, 'enable')).toHaveText('Firewall of the clusterOnOff')
    await expect(fact(page, 'filters')).toContainText('No node and no guest filters any more')
    await expect(page.getByTestId('fw-steps')).toHaveCount(0)
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.getByTestId('fw-confirm').fill('acme')
    await submit(page).click({ force: true })
    expect(await writes(page)).toEqual([])
    await page.getByTestId('fw-confirm').fill('acme-lab')
    const digest = (await get(page)).cluster.options.digest
    await saved(page)
    expect(await writes(page)).toEqual([{ method: 'POST', path: '/firewall/enable', body: { digest, enable: false, confirm: 'acme-lab' } }])
    await expect(page.getByTestId('fw-cluster-off')).toBeVisible()
    await expect(head(page)).toBeHidden()
  })
  test('turn on: the table as it would be, who starts to filter, who accepts nothing new, what is not tested, the steps', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    const d = dialog(page)
    await expect(d.getByRole('heading').first()).toHaveText('Turn on the firewall: cluster acme-lab')
    await expect(d.getByTestId('fw-doors-after').getByTestId('fw-door-row')).toHaveCount(5)
    await expect(d.getByTestId('fw-doors-after').getByTestId('fw-chip').filter({ hasText: 'OK' })).toHaveCount(50)
    await expect(fact(page, 'starts')).toContainText('Start to filter6 guests: ')
    await expect(fact(page, 'closed')).toContainText('None allowed any more: 1 guestqueue1')
    await expect(fact(page, 'untested')).toContainText('SSH to the nodes, the admins\' addresses, whether corosync gets in after a restart')
    await expect(fact(page, 'once')).toHaveText('On every node at onceAll nodes switch at the same time: new connections that no rule allows are dropped, and connection tracking starts')
    await expect(fact(page, 'dropped')).toContainText('Everything else that comes in. Overvisor cannot see, for example:')
    for (const what of ['NFS or SMB in /etc/fstab', 'Ceph that no storage in Proxmox names', 'VXLAN, EVPN', 'a quorum device', 'SNMP', 'a service of your own']) await expect(fact(page, 'dropped')).toContainText(what)
    const by = (node, check) => door(page, node, check, 'fw-doors-after').getByTestId('fw-door-by')
    await expect(by('node1', 'corosync')).toHaveText('Proxmox\'s own rule for corosync')
    await expect(by('node1', 'admin_web')).toHaveText('Rule 1 of the cluster')
    await expect(by('node5', 'console')).toHaveText('The firewall of node5 itself is off')
    await expect(d.getByTestId('fw-door-by')).toHaveCount(50)
    await expect(page.getByTestId('fw-doors').getByTestId('fw-door-by')).toHaveCount(0)
    await expect(d.getByTestId('fw-steps').locator('code')).toHaveText(COMMANDS)
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
    await d.getByTestId('fw-step-copy').first().click()
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(COMMANDS[0])
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await saved(page)
    await expect(head(page)).toContainText('turning on the cluster\'s firewall')
    await expect(page.getByTestId('fw-cluster-off')).toHaveCount(0)
  })
  test('turn on with a door that would close: the table shows which, and nothing is sent', async ({ page }) => {
    await start(page, { state: SHUT, more: ['enabled=off'] })
    await expect(page.getByTestId('fw-doors').locator('[data-tone="bad"]')).toHaveCount(0) // it is off: everything passes
    await pick(page, 'Cluster', 'enable')
    await expect(door(page, 'node1', 'admin_ssh', 'fw-doors-after')).toContainText('rule 0 of the cluster')
    await expect(door(page, 'node1', 'console', 'fw-doors-after')).toHaveText('OK')
    await expect(page.getByTestId('fw-refusal')).toContainText('Lockout guard: admins to SSH')
    await expect(page.getByTestId('fw-refusal')).toBeInViewport()
    await expect(fact(page, 'starts')).toContainText('6 guests')
    await expect(page.getByTestId('fw-steps')).toHaveCount(0) // nothing can be turned on
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
  })
  test('off is possible while nothing else is: a check runs, the guard is not set', async ({ page }) => {
    await start(page, { more: ['watch=running'] })
    await expect(page.getByTestId('fw-blocked')).toContainText('Overvisor is still checking the last change')
    await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-add-alias')).toHaveAttribute('aria-disabled', 'true')
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await saved(page)
    await expect(head(page)).toContainText('Check ended')
    await start(page, { lab: 'acme', guard: 'unset' })
    await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true')
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await saved(page)
    expect((await writes(page)).at(-1).body.enable).toBe(false)
  })
  test('a viewer changes nothing', async ({ page }) => {
    await start(page, { role: 'viewer' })
    await expect(control(page, 'Cluster')).toHaveAttribute('aria-disabled', 'true')
    await expect(control(page, 'Rule 0 of the cluster')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-doors').getByTestId('fw-door-row')).toHaveCount(5)
  })
})

test.describe('the check after a change', () => {
  test('runs, also after a reload, on another tab and for a second page; then it passed', async ({ page, context }) => {
    await start(page, { more: ['watch_time=9'] })
    await pick(page, 'Rule 3 of the cluster', 'delete')
    await saved(page)
    await expect(head(page)).toContainText('After the deletion of rule 3 of the cluster: Overvisor checks')
    await page.goto(`${NET}/nodes`)
    await expect(head(page)).toContainText('Checking the last change')
    const other = await context.newPage()
    await other.goto(`${LIVE}${NET}`)
    await expect(here(other, 'fw-cluster-rules')).toContainText('Checking the last change')
    await expect(head(other)).toContainText('Last change checked', { timeout: 15_000 })
    await expect(head(other)).toContainText('All nodes answer, and the cluster is whole.')
    await expect(head(other)).toContainText('Not tested: SSH to the nodes, the admins\' addresses, whether corosync gets in after a restart.')
    await expect(other.getByTestId('fw-add-cluster-rule')).not.toHaveAttribute('aria-disabled', 'true')
  })
  test('taken back: in plain words with the reason, the rule is gone from the page, and the note can be closed for good', async ({ page }) => {
    await start(page)
    await add(page)
    await page.getByTestId('fw-f-comment').fill('Too much')
    await saved(page)
    const rules = page.getByTestId('fw-cluster-rules').getByTestId('fw-rule')
    await expect(rules).toHaveCount(6)
    await hook(page, 'watch=undone')
    await expect(head(page)).toContainText('Change taken back')
    await expect(head(page)).toContainText('After a new rule 0 of the cluster: 10.20.0.24:8006 does not answer; node4 is offline. Overvisor has taken the change back.')
    await expect(here(page, 'fw-cluster-rules')).toContainText('Change taken back')
    await expect(rules).toHaveCount(5)
    await page.getByTestId('fw-watch-close').click()
    await expect(head(page)).toBeHidden()
    await expect(here(page, 'fw-cluster-rules')).toHaveCount(0)
    await page.reload()
    await expect(page.getByTestId('fw-doors')).toBeVisible()
    await expect(head(page)).toBeHidden()
  })
  for (const [state, title, place] of [['undo_waiting', 'Change cannot be taken back yet', ''], ['undo_failed', 'Change not taken back', ', now rule 0'], ['changed', 'Change not taken back', ', now rule 1']]) {
    test(`${state}: the API's own steps`, async ({ page }) => {
      await start(page, { more: [`watch=${state}`] })
      await expect(head(page)).toContainText(title)
      await expect(page.getByTestId('fw-watch-steps').locator('li')).toHaveCount(4)
      await expect(page.getByTestId('fw-watch-steps')).toContainText(`delete the rule IN ACCEPT -source dc/office -p tcp -dport 9090${place}.`)
      await expect(here(page, 'fw-cluster-rules')).toContainText('What to do is at the top of this page.')
    })
  }
  test('nothing answers any more: the steps stay with the last data, without another answer, and go when it is back', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 3 of the cluster', 'delete')
    await saved(page)
    await expect(head(page)).toContainText('Checking the last change')
    await expect(page.getByTestId('fw-cluster-rules').getByTestId('fw-rule')).toHaveCount(4) // the list is read again before the connection is cut
    await page.route('**/api/**', (r) => r.abort())
    await expect(head(page)).toContainText('Overvisor does not answer', { timeout: 15_000 })
    await expect(page.getByTestId('fw-watch-steps').locator('code')).toHaveText(COMMANDS)
    await expect(page.getByTestId('fw-watch-steps')).toContainText(/add the rule IN ACCEPT .* again; it was rule 3\./) // the API's own step, which came with the running check
    await expect(page.getByTestId('fw-cluster-rules').getByTestId('fw-rule')).toHaveCount(4)
    await expect(page.getByTestId('fw-doors').getByTestId('fw-door-row')).toHaveCount(5)
    await expect(page.getByTestId('fw-doors').locator('[data-tone="good"]')).toHaveCount(0) // not known any more
    await page.waitForTimeout(6000)
    await expect(page.getByTestId('fw-watch-steps')).toBeVisible()
    await page.unroute('**/api/**')
    await expect(head(page)).toContainText('Checking the last change')
    await expect(page.getByTestId('fw-watch-steps')).toHaveCount(0)
  })
})

test.describe('states of the check that the mock could not make before', () => {
  const STATES = [ // ?watch=, the headline, its tone, a part of the text, how many steps
    ['begins', 'Taking the change back', 'warn', 'node4 is offline. Overvisor looks at the nodes once more', 0],
    ['undoing', 'Taking the change back', 'warn', 'node4 is offline.', 0],
    ['undone-late', 'Change taken back', 'warn', '30 seconds later: node4 is offline.', 2],
    ['gone', 'Change is not there any more', 'warn', 'so there is nothing to take back', 0],
    ['not-there', 'Change is not there any more', 'warn', 'it was not saved, or somebody has taken it back', 0],
    ['not-open', 'Change not taken back', 'bad', 'Before this change not every door was open', 4],
    ['other', 'Change not taken back', 'bad', 'Taking the change back would not repair that', 3],
    ['unread', 'Check not finished', 'unknown', 'could not be read again whether every door is open', 0],
    ['interrupted', 'Check not finished', 'unknown', 'The API stood still while it checked', 0],
  ]
  for (const [state, title, tone, text, count] of STATES) {
    test(`${state}: "${title}"`, async ({ page }) => {
      await start(page, { more: [`watch=${state}`] })
      await expect(head(page).getByTestId('fw-chip')).toHaveText(title)
      await expect(head(page).getByTestId('fw-chip')).toHaveAttribute('data-tone', tone)
      await expect(head(page)).toContainText(text)
      await expect(page.getByTestId('fw-watch-steps').locator('li')).toHaveCount(count)
    })
  }
})

test.describe('while the cluster\'s firewall is off', () => {
  test('a change has no check after it, says so before it, and the next one need not wait', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    for (const n of [1, 2]) {
      await add(page)
      await page.getByTestId('fw-f-comment').fill(`Off ${n}`)
      await expect(fact(page, 'untested')).toHaveText('Checked afterwardsNothing: the cluster\'s firewall is off, so no node loads this now')
      await saved(page)
      await expect(page.getByTestId('fw-cluster-rules').getByTestId('fw-rule')).toHaveCount(5 + n) // read by the page: the answer does not have it
      await expect(head(page)).toBeHidden()
    }
    await expect(page.getByTestId('toast').filter({ hasText: 'could not be read again' })).toHaveCount(0)
    expect((await get(page, '/watch')).watch).toBeNull()
  })
})

test.describe('loaded again while nothing answers', () => {
  const cutAll = (page) => page.route('**/api/**', (r) => r.abort())
  const seen = (page) => page.getByTestId('fw-watch-steps')
  test('a write whose answer was lost: the steps say what the rule was, go with the first answer, and are forgotten when the API can no longer begin it', async ({ page }) => {
    await page.clock.install()
    await start(page, { state: { clusterRules: [{ type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH' }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '9155', source: '10.20.9.0/28', comment: 'Lab' }] } })
    await pick(page, 'Rule 1 of the cluster', 'delete')
    await ready(page)
    await cutAll(page)
    await submit(page).click()
    await expect(page.getByTestId('fw-dialog-silent')).toContainText('if this rule is gone, add it again as rule 1: In ACCEPT tcp from 10.20.9.0/28 to anywhere port 9155, comment: Lab', { timeout: 15_000 })
    await page.reload()
    await expect(seen(page)).toContainText('if this rule is gone, add it again as rule 1: In ACCEPT tcp from 10.20.9.0/28 to anywhere port 9155', { timeout: 15_000 })
    await expect(head(page)).toContainText('It is not known whether the last change was saved')
    await page.unroute('**/api/**')
    await expect(seen(page)).toHaveCount(0, { timeout: 15_000 })
    await page.reload()
    await expect(page.getByTestId('fw-doors')).toBeVisible()
    await expect(head(page)).toContainText('Not known whether the last change was saved') // for a minute: the API may still begin it
    await page.clock.fastForward(61_000)
    await expect(head(page)).toBeHidden({ timeout: 15_000 })
    await cutAll(page)
    await page.reload()
    await expect(page.getByTestId('fw-failed')).toBeVisible({ timeout: 15_000 })
    await page.waitForTimeout(6000) // two answers that did not come
    await expect(seen(page)).toHaveCount(0) // nothing is under way any more
  })
})

test.describe('turning it off after an outcome that is not known', () => {
  test('turning on was saved without an answer, and the page still has "off": it is turned off with the current values', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await page.route(/\/firewall\/enable$/, cut)
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await ready(page)
    let reads = false
    await page.route(/\/firewall(\/objects|\/doors)?$/, (r) => (r.request().method() === 'GET' && !reads ? r.abort() : r.fallback()))
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await page.getByTestId('fw-cancel').click()
    await page.unroute(/\/firewall\/enable$/)
    await expect(page.getByTestId('fw-doors').locator('[data-tone="good"]')).toHaveCount(0) // from before it
    await pick(page, 'Cluster', 'enable')
    await expect(fact(page, 'enable')).toHaveText('Firewall of the clusterNot knownOff')
    await page.getByTestId('fw-cancel').click()
    reads = true
    await pick(page, 'Cluster', 'enable') // on the page's old digest: 409 "changed" makes the dialog read again
    await expect(fact(page, 'enable')).toHaveText('Firewall of the clusterOnOff')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await saved(page)
    expect((await get(page)).cluster.enabled).toBe(false)
    expect((await writes(page)).map((w) => w.body.enable)).toEqual([true, false])
  })
})

test.describe('a lost answer', () => {
  for (const [label, open, url] of [['a rule', async (p) => { await add(p); await p.getByTestId('fw-f-comment').fill('Once') }, /\/firewall\/rules$/], ['turning it on', async (p) => { await pick(p, 'Cluster', 'enable'); await p.getByTestId('fw-confirm').fill('acme-lab') }, /\/firewall\/enable$/]]) {
    test(`${label}: not known, no button to send it again, one write, and off until the page was read again`, async ({ page }) => {
      await start(page, { more: label === 'a rule' ? [] : ['enabled=off'] })
      await page.route(url, cut)
      await open(page)
      await ready(page)
      let reads = true
      await page.route(/\/firewall(\/objects|\/doors)?$/, (r) => (r.request().method() === 'GET' && !reads ? r.abort() : r.fallback()))
      reads = false
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
      await expect(submit(page)).toHaveCount(0)
      await page.keyboard.press('Enter')
      await page.getByTestId('fw-cancel').click()
      await expect(page.getByTestId('fw-add-cluster-rule')).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId('fw-cluster-off')).toHaveCount(0) // not known
      // turning it off is the way out, and all that is left
      await control(page, 'Cluster').click()
      await expect(page.getByTestId('fw-do-policy')).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId('fw-do-enable')).toHaveText('Turn off…')
      await expect(page.getByTestId('fw-do-enable')).not.toHaveAttribute('aria-disabled', 'true')
      await page.keyboard.press('Escape')
      reads = true
      await page.unroute(url)
      await page.reload()
      await expect(head(page)).toContainText('Checking the last change')
      expect(await writes(page)).toHaveLength(1)
    })
  }
  test('and then nothing answers: the steps are in the dialog', async ({ page }) => {
    await start(page, { more: ['enabled=off'] })
    await pick(page, 'Cluster', 'enable')
    await page.getByTestId('fw-confirm').fill('acme-lab')
    await ready(page)
    await page.route('**/api/**', (r) => r.abort())
    await submit(page).click()
    const box = page.getByTestId('fw-dialog-silent')
    await expect(box).toContainText('Overvisor does not answer', { timeout: 15_000 })
    await expect(box.locator('code')).toHaveText(COMMANDS)
    await expect(box).toContainText('Options: set Firewall to No')
    await noAxe(page)
    await page.getByTestId('fw-cancel').click()
    await expect(page.getByTestId('fw-watch-steps').locator('code')).toHaveText(COMMANDS)
  })
  test('somebody else was faster: 409, the current values, and the same rule is not made a second time', async ({ page }) => {
    await start(page)
    await add(page)
    await page.getByTestId('fw-f-comment').fill('Twice')
    await ready(page)
    const digest = (await get(page)).cluster.rules[0].digest
    await page.request.post(`${API}/rules`, { headers: { 'X-Overvisor-Intent': '1' }, data: { digest, rule: { ...RULE, comment: 'Twice' } } })
    await hook(page, 'watch=none')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toBeVisible()
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await expect(dialog(page)).toContainText('The same rule is rule 0 already')
    expect(await writes(page)).toHaveLength(1)
  })
})

test('a rule keeps the nodes from loading their files: what does not repair it is refused, its deletion is let through', async ({ page }) => {
  await start(page, { state: { clusterRules: [{ type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '08080' }, { type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH', source: '+dc/management' }, { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '8006', source: 'dc/office' }] } })
  await expect(door(page, 'node1', 'console')).toContainText('cannot apply its files: rule 0 of the cluster has the port 08080')
  await pick(page, 'Rule 1 of the cluster', 'delete')
  await expect(page.getByTestId('fw-refusal')).toContainText('08080')
  await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await expect(dialog(page)).toHaveCount(0)
  await pick(page, 'Rule 0 of the cluster', 'delete')
  await expect(page.getByTestId('fw-refusal')).toHaveCount(0)
  await saved(page)
  await expect(door(page, 'node1', 'console')).toHaveText('OK')
  expect(await writes(page)).toHaveLength(1)
})

test('on an nftables node the set blacklist has no effect, and says so', async ({ page }) => {
  await start(page, { lab: 'acme', guard: 'unset', state: { entries: { blacklist: [{ cidr: '10.20.6.0/24' }] } } })
  await expect(page.locator('[data-testid=fw-ipset-entry][data-set=blacklist]').getByTestId('fw-itself')).toHaveText('Has no effect on node2its nftables firewall does not use it')
  await expect(page.getByTestId('fw-itself')).toHaveCount(1)
  await start(page, { state: { entries: { blacklist: [{ cidr: '10.20.6.0/24' }] } } })
  await expect(page.getByTestId('fw-itself')).toHaveCount(0)
})

test('the keyboard: turn on from the menu, and the focus comes back', async ({ page }) => {
  await start(page, { more: ['enabled=off'] })
  await control(page, 'Cluster').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-do-policy')).toBeFocused()
  await page.keyboard.press('End')
  await expect(page.getByTestId('fw-do-enable')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(dialog(page)).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog(page)).toHaveCount(0)
  await expect(control(page, 'Cluster')).toBeFocused()
})

for (const theme of ['light', 'dark']) for (const width of [390, 1440]) {
  test(`axe and no sideways scroll, ${theme}, ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await setTheme(page, theme)
    const wide = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
    await start(page, { state: SHUT, more: ['watch=undo_waiting', 'watch=undo_failed'] })
    await expect(page.getByTestId('fw-watch-steps')).toBeVisible()
    await noAxe(page)
    expect(await wide()).toBe(0)
    await hook(page, 'watch=none')
    await hook(page, 'enabled=off')
    await page.reload()
    await pick(page, 'Cluster', 'enable')
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await noAxe(page)
    expect(await wide()).toBe(0)
    expect(await dialog(page).locator('[data-scroll-region=y]').evaluate((e) => e.scrollWidth - e.clientWidth)).toBe(0)
  })
}

// SCREENSHOTS=1 npx playwright test e2e/firewall-cluster-rules.spec.js -g pictures → docs/screenshots/firewall-*.png
test.describe('pictures', () => {
  test.skip(!process.env.SCREENSHOTS)
  for (const theme of ['light', 'dark']) for (const [size, width, height] of [['', 1440, 1000], ['-phone', 390, 844]]) {
    test(`${theme}${size}`, async ({ page }) => {
      test.setTimeout(60_000)
      await page.setViewportSize({ width, height })
      await setTheme(page, theme)
      const shot = (name) => page.screenshot({ path: `docs/screenshots/firewall-${name}${size}-${theme}.png`, animations: 'disabled' })
      const top = () => page.evaluate(() => { document.activeElement?.blur?.(); scrollTo(0, 0) })
      await start(page, { state: SHUT })
      await page.getByTestId('fw-access').evaluate((e) => scrollBy(0, e.getBoundingClientRect().top - document.querySelector('header').offsetHeight - 12))
      await page.waitForTimeout(500) // the browser paints what has come into sight
      await shot('access')
      await hook(page, 'enabled=off')
      await page.reload()
      await pick(page, 'Cluster', 'enable')
      await expect(page.getByTestId('fw-refusal')).toBeVisible()
      await shot('turn-on-refused')
      await start(page, { more: ['enabled=off'] })
      await pick(page, 'Cluster', 'enable')
      await expect(fact(page, 'starts')).toContainText('6 guests')
      await shot('turn-on')
      await start(page, { more: ['watch=undone'] })
      await top()
      await shot('taken-back')
      await start(page)
      await add(page)
      await page.getByTestId('fw-f-proto').selectOption('tcp')
      await page.getByTestId('fw-f-dport').fill('9100')
      await page.getByTestId('fw-f-comment').fill('Metrics')
      await saved(page)
      await expect(head(page)).toContainText('Checking the last change')
      await top()
      await shot('checking')
      await page.route('**/api/**', (r) => r.abort())
      await expect(page.getByTestId('fw-watch-steps')).toBeVisible({ timeout: 15_000 })
      await top()
      await shot('no-answer')
    })
  }
})
