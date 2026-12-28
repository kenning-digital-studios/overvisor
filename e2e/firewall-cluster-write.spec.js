// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 3: changing security groups, aliases and IP sets on Network → Firewall, in the pve build against the mock API (e2e/mock-fw03.mjs answers as
// api/tests/test_fw03_contract.py says). What reached "Proxmox" is read from the mock's list of writes.
import AxeBuilder from '@axe-core/playwright'
import { readFileSync } from 'node:fs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const lab = JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/firewall-shared.json', import.meta.url), 'utf8'))
const NET = '/c/acme-lab/network'
const API = '/api/v1/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const tab = (page) => page.getByTestId('fw-tab')
/** The cluster of the contract test: three groups, four aliases, three IP sets; web1 (251) and web2 (252) use webservers, web1 the set suppliers. */
async function start(page, { role = 'admin', guard = 'ok', more = [], state = null, path = NET } = {}) {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, `lab=shared&guard=${guard}`)
  if (state) await hook(page, `state=${encodeURIComponent(JSON.stringify(state))}`)
  for (const q of more) await hook(page, q)
  await page.goto(path)
  await expect(tab(page)).toBeVisible()
  await expect(page.getByTestId('fw-pending')).toHaveCount(0)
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
const saved = async (page) => { await submit(page).click(); await expect(dialog(page)).toHaveCount(0) }
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const noAxe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
const json = (status, body) => (r) => r.fulfill({ status, json: body })
const cut = async (r) => { await r.fetch(); await r.abort() } // saved, and the connection is lost
const isWrite = (u) => /\/api\/v1\/(clusters\/[^/]+\/)?firewall\/(groups|aliases|ipsets)/.test(u.pathname)
const isRead = (u) => /\/firewall(\/objects)?$/.test(u.pathname) && !/\/vms\//.test(u.pathname)
const group = (page, name) => page.locator(`[data-testid=fw-group][data-group="${name}"]`)
const RULE = { type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: null, source: null, dest: null, sport: null, dport: null, iface: null, log: null, comment: null }
const digests = async (page) => {
  const f = (await (await page.request.get(API)).json()).data
  const o = (await (await page.request.get(`${API}/objects`)).json()).data
  return { groups: f.groups[0].digest, web: f.groups.find((g) => g.group === 'webservers').rules[0].digest, aliases: f.aliases[0].digest, ipsets: f.ipsets[0].digest, set: o.ipsets.find((s) => s.name === 'suppliers').entries_digest }
}
const addTo = (g) => (p) => group(p, g).getByTestId('fw-add-rule').click()

// label, how to open the dialog, what to fill in, the write it must send (method, path, body without digest), which digest, a line of the facts, who uses it
const NONE = 'Used byNo guest'
const TWO = 'Used by2 guests: web1, web2'
const ONE = 'Used by1 guest: web1'
const OPS = [
  ['group_add', (p) => p.getByTestId('fw-add-group').click(), async (p) => { await p.getByTestId('fw-f-name').fill('dns'); await p.getByTestId('fw-f-comment').fill('Name servers') }, 'POST', '/groups', { name: 'dns', comment: 'Name servers' }, 'groups', ['name', 'Name—dns'], NONE],
  ['group_edit', (p) => pick(p, 'Security group webservers', 'edit'), (p) => p.getByTestId('fw-f-comment').fill('Later'), 'PUT', '/groups/webservers', { comment: 'Later' }, 'groups', ['comment', 'CommentHTTP and HTTPS from everywhereLater'], TWO],
  ['group_delete', (p) => pick(p, 'Security group spare', 'delete'), (p) => p.getByTestId('fw-confirm').fill('spare'), 'DELETE', '/groups/spare', { confirm: 'spare' }, 'groups', ['name', 'Security groupIn the listDeleted'], NONE],
  ['rule_add', addTo('webservers'), async (p) => { await p.getByTestId('fw-f-proto').selectOption('tcp'); await p.getByTestId('fw-f-dport').fill('8443'); await p.getByTestId('fw-f-source').selectOption('+dc/suppliers') }, 'POST', '/groups/webservers/rules', { rule: { ...RULE, proto: 'tcp', dport: '8443', source: '+dc/suppliers' } }, 'web', ['source', 'Source—+dc/suppliers'], TWO],
  ['rule_edit', (p) => pick(p, 'Rule 1 of webservers', 'edit'), (p) => p.getByTestId('fw-f-comment').fill('Shop'), 'PUT', '/groups/webservers/rules/1', { rule: { ...RULE, macro: 'HTTPS', comment: 'Shop' } }, 'web', ['comment', 'Comment—Shop'], TWO],
  ['rule off', (p) => pick(p, 'Rule 1 of webservers', 'toggle'), null, 'PUT', '/groups/webservers/rules/1', { rule: { ...RULE, macro: 'HTTPS', enable: false } }, 'web', ['enable', 'OnYesNo'], TWO],
  ['rule_move down', (p) => pick(p, 'Rule 0 of webservers', 'down'), null, 'POST', '/groups/webservers/rules/0/move', { to: 1 }, 'web', ['to', 'Position01'], TWO],
  ['rule_move up', (p) => pick(p, 'Rule 1 of webservers', 'up'), null, 'POST', '/groups/webservers/rules/1/move', { to: 0 }, 'web', ['to', 'Position10'], TWO],
  ['rule_delete', (p) => pick(p, 'Rule 1 of webservers', 'delete'), null, 'DELETE', '/groups/webservers/rules/1', {}, 'web', ['rule', 'Rule 1In the listDeleted'], TWO],
  ['alias_add', (p) => p.getByTestId('fw-add-alias').click(), async (p) => { await p.getByTestId('fw-f-name').fill('Shop'); await p.getByTestId('fw-f-cidr').fill('10.20.0.90') }, 'POST', '/aliases', { name: 'shop', cidr: '10.20.0.90', comment: null }, 'aliases', ['name', 'Name—shop'], NONE],
  ['alias_edit', (p) => pick(p, 'Alias partners', 'edit'), (p) => p.getByTestId('fw-f-cidr').fill('10.20.7.0/24'), 'PUT', '/aliases/partners', { cidr: '10.20.7.0/24', comment: null }, 'aliases', ['cidr', 'Address10.20.4.0/2410.20.7.0/24'], ONE],
  ['alias_delete', (p) => pick(p, 'Alias spare', 'delete'), (p) => p.getByTestId('fw-confirm').fill('spare'), 'DELETE', '/aliases/spare', { confirm: 'spare' }, 'aliases', ['name', 'Alias10.20.0.81Deleted'], NONE],
  ['ipset_add', (p) => p.getByTestId('fw-add-ipset').click(), (p) => p.getByTestId('fw-f-name').fill('contractors'), 'POST', '/ipsets', { name: 'contractors', comment: null }, 'ipsets', ['name', 'Name—contractors'], NONE],
  ['ipset_edit', (p) => pick(p, 'IP set printers', 'edit'), (p) => p.getByTestId('fw-f-name').fill('later'), 'PUT', '/ipsets/printers', { comment: 'Not used yet', rename: 'later' }, 'ipsets', ['name', 'Nameprinterslater'], NONE],
  ['ipset_delete', (p) => pick(p, 'IP set printers', 'delete'), (p) => p.getByTestId('fw-confirm').fill('printers'), 'DELETE', '/ipsets/printers', { confirm: 'printers' }, 'ipsets', ['name', 'IP setIn the listDeleted'], NONE],
  ['entry_add', (p) => pick(p, 'IP set suppliers', 'add-entry'), (p) => p.getByTestId('fw-f-cidr-text').fill('10.20.3.0/24'), 'POST', '/ipsets/suppliers/entries', { cidr: '10.20.3.0/24', nomatch: false, comment: null }, 'set', ['cidr', 'Address—10.20.3.0/24'], ONE],
  ['entry_edit', (p) => pick(p, 'Entry 10.20.5.0/24 of suppliers', 'edit'), (p) => p.getByTestId('fw-f-nomatch').selectOption('nomatch'), 'PUT', '/ipsets/suppliers/entries', { cidr: '10.20.5.0/24', nomatch: true, comment: 'Second' }, 'set', ['nomatch', 'MatchIn the setExcluded (nomatch)'], ONE],
  ['entry_delete', (p) => pick(p, 'Entry 10.20.0.68 of suppliers', 'delete'), null, 'DELETE', '/ipsets/suppliers/entries', { cidr: '10.20.0.68' }, 'set', ['cidr', 'EntryIn the setDeleted'], ONE],
]

test.describe('every change', () => {
  for (const [label, open, fill, method, path, body, digest, [key, line], used] of OPS) {
    test(`${label}: checked first, the facts, one write`, async ({ page }) => {
      await start(page)
      const before = await digests(page)
      const checks = []
      page.on('request', (r) => { if (r.url().endsWith('/firewall/check')) checks.push(r.postDataJSON()) })
      await open(page)
      await expect(dialog(page).getByRole('heading')).toContainText(/^rule/.test(label) ? 'webservers' : 'on cluster acme-lab')
      await fill?.(page)
      await expect(fact(page, key)).toHaveText(line)
      await expect(fact(page, 'guests')).toHaveText(used)
      await expect(fact(page, 'closed')).toHaveCount(0)
      await expect(fact(page, 'filters')).toHaveCount(0)
      await ready(page)
      expect(await writes(page)).toEqual([])
      const { confirm: _typed, ...asked } = body
      expect(checks.at(-1)).toMatchObject({ digest: before[digest], ...asked })
      await saved(page)
      expect(await writes(page)).toEqual([{ method, path: `/firewall${path}`, body: { digest: before[digest], ...body } }])
      await expect(page.getByRole('status').filter({ hasText: 'Saved:' })).toContainText('cluster acme-lab')
      await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    })
  }

  test('the page shows what was saved', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1 of webservers', 'delete')
    await ready(page)
    await saved(page)
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(2)
    await page.getByTestId('fw-add-group').click()
    await page.getByTestId('fw-f-name').fill('dns')
    await ready(page)
    await saved(page)
    await expect(group(page, 'dns')).toContainText('This group has no rules.')
    await pick(page, 'IP set suppliers', 'add-entry')
    await page.getByTestId('fw-f-cidr-text').fill('10.20.3.0/24')
    await ready(page)
    await saved(page)
    await expect(control(page, 'Entry 10.20.3.0/24 of suppliers')).toBeVisible()
  })

  test('a rule of a group is in or out, without an interface, and names what the cluster has', async ({ page }) => {
    await start(page)
    await addTo('spare')(page)
    await expect(page.getByTestId('fw-f-type').locator('option')).toHaveText(['In', 'Out'])
    await expect(page.getByTestId('fw-f-iface')).toHaveCount(0)
    await expect(page.getByTestId('fw-f-source').locator('option[value="+dc/suppliers"]')).toHaveCount(1)
    await expect(submit(page)).toHaveText('Add as rule 0')
  })

  test('a group keeps its name: its dialog has the comment alone', async ({ page }) => {
    await start(page)
    await pick(page, 'Security group spare', 'edit')
    await expect(page.getByTestId('fw-f-comment')).toBeVisible()
    await expect(page.getByTestId('fw-f-name')).toHaveCount(0)
  })
})

test.describe('what closes guests', () => {
  const DROP = async (page) => {
    await addTo('webservers')(page)
    await page.getByTestId('fw-f-action').selectOption('DROP')
  }
  test('the guests are named, and the group\'s name must be typed', async ({ page }) => {
    await start(page)
    await DROP(page)
    await expect(fact(page, 'closed')).toHaveText('New connections inNone allowed any more: 2 guestsweb1, web2')
    await expect(fact(page, 'closed').getByRole('link', { name: 'web2' })).toHaveAttribute('href', /\/guests\/252\/firewall$/)
    await expect(fact(page, 'closed').getByTestId('fw-chip')).toHaveAttribute('data-tone', 'warn')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.getByTestId('fw-confirm').fill('web1')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.getByTestId('fw-confirm').fill('webservers')
    await ready(page)
    await saved(page)
    expect((await writes(page))[0].body.confirm).toBe('webservers')
  })

  test('while the cluster\'s firewall is off: what would be, not what is; the name is typed all the same', async ({ page }) => {
    await page.route(/\/firewall$/, async (r) => { const a = await r.fetch(); const b = await a.json(); b.data.cluster.enabled = false; await r.fulfill({ response: a, json: b }) })
    await start(page)
    await DROP(page)
    await expect(fact(page, 'closed')).toHaveText('New connections inNone would be allowed any more once it filters: 2 guestsweb1, web2')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
  })

  test('the write says that the name is needed after all: the field appears, and nothing was sent', async ({ page }) => {
    await start(page)
    await page.route('**/firewall/check', async (r) => { const a = await r.fetch(); const b = await a.json(); await r.fulfill({ response: a, json: { ...b, confirm_needed: false, closes: [] } }) })
    await DROP(page)
    await ready(page)
    await submit(page).click()
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
    await expect(fact(page, 'closed')).toContainText('2 guests')
    await expect(fact(page, 'guests')).toHaveText(TWO)
    expect(await writes(page)).toEqual([])
    await page.getByTestId('fw-confirm').fill('webservers')
    await saved(page)
    expect(await writes(page)).toHaveLength(1)
  })

  test('more than ten guests: the first ten and how many more', async ({ page }) => {
    await start(page)
    const guests = Array.from({ length: 13 }, (_, i) => ({ vmid: 300 + i, node: 'node1', name: `shop${i}` }))
    await page.route('**/firewall/check', json(200, { ok: true, confirm_needed: true, guests, closes: guests }))
    await DROP(page)
    for (const k of ['guests', 'closed']) {
      await expect(fact(page, k).getByRole('link')).toHaveCount(10)
      await expect(fact(page, k)).toContainText('13 guests')
      await expect(fact(page, k)).toContainText('shop9 and 3 more')
    }
  })
})

test.describe('who uses it, and what cannot be changed', () => {
  const REF = { type: 'in', action: 'ACCEPT', enable: true, source: '+suppliers' }
  const off = async (page, name, id) => {
    const b = control(page, name)
    await expect(b).toHaveAttribute('aria-disabled', 'true')
    await expect(b).toHaveAttribute('aria-describedby', id)
    await b.click({ force: true })
    await expect(page.getByRole('menu')).toHaveCount(0)
  }

  test('used by the rules of a node, or by Proxmox itself: that is said, and since phase 4 it can be changed', async ({ page }) => {
    await start(page)
    const set = page.getByTestId('fw-ipset-list')
    const alias = page.getByTestId('fw-alias-list')
    await expect(page.getByTestId('fw-why-not')).toHaveCount(0)
    for (const name of ['IP set management', 'Entry 10.20.0.99 of management', 'Alias office']) {
      await control(page, name).click()
      await expect(page.getByTestId('fw-do-edit')).not.toHaveAttribute('aria-disabled', 'true')
      await page.keyboard.press('Escape')
    }
    const used = (scope, name) => scope.locator('tr').filter({ hasText: name }).first().getByTestId('fw-uses')
    await expect(used(set, 'management')).toHaveText('Proxmox itself, on every node')
    await expect(used(alias, 'monitoring')).toHaveText('the cluster rules (rule 3)node3 (rule 0)')
    await expect(used(alias, 'spare')).toHaveText('Not used')
    await expect(used(alias, 'partners').getByRole('link', { name: 'web1' })).toHaveAttribute('href', /\/guests\/251\/firewall$/)
    await control(page, 'Alias partners').click()
    await expect(page.getByTestId('fw-do-delete')).toContainText('Still used')
  })

  test('a group in the rules of a node, and one in the firewall of a VNet', async ({ page }) => {
    const names = (g) => ({ type: 'group', action: g, enable: true })
    await start(page, { state: { nodeRules: { node3: [names('webservers')] }, vnets: { vnet1: [names('spare')] } } })
    await expect(group(page, 'webservers').getByTestId('fw-why-not')).toHaveCount(0)
    await expect(group(page, 'spare').getByTestId('fw-why-not')).toHaveText('Used by VNet rulesRule 0 of the VNet vnet1 names it. What the firewall of a VNet does with it was not checked. Change it in Proxmox.')
    await expect(group(page, 'backup-clients').getByTestId('fw-why-not')).toHaveCount(0)
    await off(page, 'Security group spare', 'fw-why-group-spare')
    await expect(group(page, 'spare').getByTestId('fw-add-rule')).toHaveAttribute('aria-describedby', 'fw-why-group-spare')
    await expect(control(page, 'Rule 0 of webservers')).not.toHaveAttribute('aria-disabled', 'true')
    await expect(dialog(page)).toHaveCount(0)
  })

  test('the dialog that deletes a group has one row "Security group"', async ({ page }) => {
    await start(page)
    await pick(page, 'Security group spare', 'delete')
    await expect(page.getByTestId('fw-facts').getByRole('rowheader', { name: 'Security group' })).toHaveCount(1)
    await expect(page.getByTestId('fw-what')).toHaveText('Namespare')
  })

  test('through a set or a group: by what', async ({ page }) => {
    await start(page, { state: { nodeRules: { node3: [REF] } } })
    await expect(page.getByTestId('fw-alias-list').locator('tr').filter({ hasText: 'partners' }).getByTestId('fw-uses')).toContainText('node3 (rule 0) through IP set suppliers')
    await expect(page.getByTestId('fw-why-not')).toHaveCount(0)
    await start(page, { state: { vnets: { vnet1: [REF] } } })
    const why = 'What the firewall of a VNet does with it was not checked. Change it in Proxmox.'
    await expect(page.locator('#fw-why-ipset-suppliers')).toHaveText(`Used by VNet rulesRule 0 of the VNet vnet1 names it. ${why}`)
    await expect(page.locator('#fw-why-alias-partners')).toHaveText(`Used by VNet rulesRule 0 of the VNet vnet1 names it through the IP set suppliers. ${why}`)
  })

  test('a group or a set that nobody uses, and that names it: it is listed, and Delete is off; what only guests use says through what', async ({ page }) => {
    await start(page, { state: { groupRules: { 'backup-clients': [{ type: 'out', action: 'ACCEPT', enable: true, dest: '10.20.0.1, DC/Spare' }, { type: 'out', action: 'ACCEPT', enable: false, source: 'spare', dest: '+dc/printers' }] }, entries: { printers: [{ cidr: 'dc/spare' }] } } })
    const row = (section, name) => page.getByTestId(section).locator('tbody tr').filter({ has: control(page, name) }).first().getByTestId('fw-uses')
    await expect(row('fw-alias-list', 'Alias spare')).toHaveText('security group backup-clients (rules 0, 1)IP set printers')
    await expect(row('fw-ipset-list', 'IP set printers')).toHaveText('security group backup-clients (rule 1)')
    await expect(row('fw-alias-list', 'Alias partners')).toHaveText('IP set suppliersweb1')
    await control(page, 'Alias spare').click()
    await expect(page.getByTestId('fw-do-delete')).toContainText('Still used')
    await expect(page.getByTestId('fw-do-edit')).not.toHaveAttribute('aria-disabled', 'true')
  })

  test('it begins to be used by a VNet while its dialog is open: the refusal with its reason and fix, and nothing is sent', async ({ page }) => {
    await start(page)
    await pick(page, 'IP set suppliers', 'add-entry')
    await hook(page, `state=${encodeURIComponent(JSON.stringify({ vnets: { vnet1: [REF] } }))}`)
    await page.getByTestId('fw-f-cidr-text').fill('10.20.3.0/24')
    const box = page.getByTestId('fw-refusal')
    await expect(box.getByTestId('fw-chip')).toHaveText('Lockout guard: used by the rules of a VNet')
    await expect(page.getByTestId('fw-refusal-why')).toContainText('vnet1')
    await expect(page.getByTestId('fw-refusal-fix')).toContainText('Proxmox')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
  })

  test('it begins to be used by a node while its dialog is open: the facts say what still reaches the nodes', async ({ page }) => {
    await start(page)
    await pick(page, 'IP set suppliers', 'add-entry')
    await hook(page, `state=${encodeURIComponent(JSON.stringify({ nodeRules: { node3: [REF] } }))}`)
    await page.getByTestId('fw-f-cidr-text').fill('10.20.3.0/24')
    await expect(fact(page, 'doors')).toHaveText('Access to nodesOpen on 5 nodes')
  })

  test('a group with rules, a set with entries, and what is used are not deleted: the menu says why', async ({ page }) => {
    await start(page)
    for (const [name, why] of [['Security group webservers', 'Remove its rules first'], ['IP set suppliers', 'Remove its entries first']]) {
      await control(page, name).click()
      await expect(page.getByTestId('fw-do-delete')).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId('fw-do-delete')).toContainText(why)
      await page.keyboard.press('Escape')
    }
  })
})

/** Every button of the three sections. */
const controls = (page) => page.locator('[data-testid=fw-groups], [data-testid=fw-alias-list], [data-testid=fw-ipset-list]').getByRole('button')
const allOff = async (page) => {
  await expect.poll(() => controls(page).count()).toBeGreaterThan(20)
  const at = await controls(page).evaluateAll((all) => all.map((b) => [b.getAttribute('aria-disabled'), b.getAttribute('aria-describedby')]))
  expect(at.filter(([d, by]) => d !== 'true' || by !== 'fw-blocked')).toEqual([])
  for (const b of [page.getByTestId('fw-add-group'), page.getByTestId('fw-add-alias'), control(page, 'Rule 0 of webservers'), control(page, 'IP set printers')]) {
    await b.click({ force: true })
    for (const k of ['Enter', 'Space', 'ArrowDown']) await page.keyboard.press(k)
  }
  await expect(page.locator('dialog[open], [role=menu]')).toHaveCount(0)
}

test.describe('nothing can be changed', () => {
  for (const [name, opts, why] of [
    ['a viewer', { role: 'viewer' }, /Needs overvisor-admins/],
    ['the guard is not set up', { guard: 'unset' }, /firewall_guard/],
    ['a node is offline', { more: ['cluster=offline'] }, /Offline: node3/],
    ['a guest could not be read', { more: ['dc=unread-guest'] }, /^Read onlyWho uses the security groups, aliases and IP sets cannot be told\. Not read: the firewall of guest 236 \(helpdesk1\)\.Fix: Check that in Proxmox and try again, or change it in Proxmox\.$/],
    ['nftables', { more: ['dc=nftables'] }, /nftables/],
  ]) {
    test(`${name}: one row says why, and every control is off`, async ({ page }) => {
      await start(page, opts)
      await expect(page.getByTestId('fw-blocked')).toHaveText(why)
      // the reason stands once, in the row; the objects have the chip alone
      if (name === 'a guest could not be read') await expect(group(page, 'webservers').getByTestId('fw-why-not')).toHaveText('Use not known')
      await allOff(page)
      expect(await writes(page)).toEqual([])
    })
  }

  test('who uses what could not be read: the page is there, the row says so, and the next read brings the controls back', async ({ page }) => {
    await page.clock.install()
    await start(page, { more: ['fail=objects'] })
    await expect(page.getByTestId('fw-blocked')).toContainText('Who uses the security groups, aliases and IP sets could not be read')
    await expect(page.getByTestId('fw-alias-list').getByTestId('fw-uses').first()).toHaveCount(0)
    await allOff(page)
    await hook(page, 'fail=none')
    await page.clock.runFor(31_000)
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
  })

  test('only the read of who uses what met an error: it is listed with the others that could not be read', async ({ page }) => {
    await page.route('**/firewall/objects', async (r) => { const a = await r.fetch(); const b = await a.json(); b.data.errors = [{ scope: 'guest.ipsets', node: 'node5', vmid: 236, error: 'not_permitted' }]; await r.fulfill({ response: a, json: b }) })
    await start(page)
    await expect(page.getByTestId('fw-error')).toHaveText('the list of IP sets of helpdesk1: Proxmox does not permit it')
  })

  test('the firewall was read, and its second read fails: it stays, it says that it is older, nothing can be changed, and the next read brings the controls back', async ({ page }) => {
    await page.clock.install()
    let go
    let n = 0
    const wait = new Promise((ok) => { go = ok })
    await page.route('**/firewall/objects', async (r) => { await wait; await r.continue() })
    await page.route(/\/firewall$/, (r) => { n += 1; return n === 1 ? r.continue() : r.fulfill({ status: 503, json: { error: 'cluster_unreachable' } }) })
    await page.goto('/__mock/session?role=admin')
    await hook(page, 'lab=shared&guard=ok')
    await page.goto(NET)
    await expect(page.getByTestId('fw-pending')).toBeVisible()
    go()
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    await expect(page.getByTestId('fw-refresh-failed')).toBeVisible()
    await expect(page.getByTestId('fw-failed')).toHaveCount(0)
    await expect(page.getByTestId('fw-blocked')).toContainText('The firewall of this cluster could not be read again')
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(3)
    await allOff(page)
    await page.unroute(/\/firewall$/)
    await page.clock.runFor(61_000)
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    await expect(page.getByTestId('fw-refresh-failed')).toHaveCount(0)
    await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
  })

  test('while who uses what is being read: the page is there, and every control is off', async ({ page }) => {
    let go
    const wait = new Promise((ok) => { go = ok })
    await page.route('**/firewall/objects', async (r) => { await wait; await r.continue() })
    await page.goto('/__mock/session?role=admin')
    await hook(page, 'lab=shared&guard=ok')
    await page.goto(NET)
    await expect(page.getByTestId('fw-pending')).toHaveText('Reading who uses the security groups, aliases and IP sets…')
    await expect(group(page, 'webservers').getByTestId('fw-rule')).toHaveCount(3)
    await allOff(page)
    go()
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
  })
})

test.describe('changed in the meantime', () => {
  const elsewhere = (page) => hook(page, `state=${encodeURIComponent(JSON.stringify({ groupRules: { webservers: [{ type: 'in', action: 'ACCEPT', enable: true, macro: 'SSH' }, { type: 'in', action: 'ACCEPT', enable: true, macro: 'HTTP' }, { type: 'in', action: 'ACCEPT', enable: true, macro: 'HTTPS' }] } }))}`)
  test('found by the check: the dialog reads again, keeps the input and follows the rule to its new number', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1 of webservers', 'edit')
    await elsewhere(page)
    await page.getByTestId('fw-f-comment').fill('Shop')
    await expect(page.getByTestId('fw-changed')).toContainText('The cluster\'s firewall was changed in the meantime.')
    await expect(dialog(page).getByRole('heading')).toContainText('rule 2')
    await expect(page.getByTestId('fw-f-comment')).toHaveValue('Shop')
    await ready(page)
    await saved(page)
    expect((await writes(page)).map((w) => w.path)).toEqual(['/firewall/groups/webservers/rules/2'])
  })

  test('the group is gone: the dialog cannot send anything', async ({ page }) => {
    await start(page)
    await pick(page, 'Security group spare', 'edit')
    await hook(page, `state=${encodeURIComponent(JSON.stringify({ gone: ['group/spare'] }))}`)
    await page.getByTestId('fw-f-comment').fill('Later')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.waitForTimeout(800)
    await submit(page).click({ force: true })
    expect(await writes(page)).toEqual([])
  })
})

// A change must not be made twice after a lost answer, by any path
test.describe('after an unknown outcome nothing makes the same change a second time', () => {
  for (const [label, open, fill, method] of OPS) {
    test(`${label}: saved, the answer lost, the page cannot read again: every control is off until it has read`, async ({ page }) => {
      await page.clock.install()
      await start(page)
      await open(page)
      await fill?.(page)
      await page.clock.runFor(1000)
      await ready(page)
      await page.route(isRead, json(503, { error: 'cluster_unreachable' }))
      await page.route(isWrite, cut)
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
      await expect(submit(page)).toHaveCount(0)
      await page.getByTestId('fw-cancel').click()
      await expect(dialog(page)).toHaveCount(0)
      const row = page.getByTestId('fw-blocked')
      await expect(row).toContainText('Not known whether it was saved: ')
      await expect(row).toContainText('cluster acme-lab. The firewall was not read again after that.')
      await allOff(page)
      await page.clock.runFor(31_000)
      await expect(row).toBeVisible()
      await page.unroute(isRead)
      await page.clock.runFor(61_000)
      await expect(row).toHaveCount(0)
      await expect(page.getByTestId('fw-add-group')).not.toHaveAttribute('aria-disabled', 'true')
      expect((await writes(page)).map((w) => w.method)).toEqual([method])
    })
  }

  /** A new rule that is saved while its answer is held back; `answer` loses it. */
  async function slow(page) {
    let answer
    const wait = new Promise((ok) => { answer = ok })
    await page.route('**/firewall/groups/webservers/rules', async (r) => { await r.fetch(); await wait; await r.abort() })
    const fill = async () => {
      await addTo('webservers')(page)
      await page.getByTestId('fw-f-macro').selectOption('SSH')
      await page.getByTestId('fw-f-comment').fill('Once')
    }
    await fill()
    await ready(page)
    await submit(page).click()
    await page.keyboard.press('Escape')
    await expect(dialog(page)).toHaveCount(0)
    return { answer, fill }
  }
  const once = async (page) => {
    await expect(group(page, 'webservers').getByTestId('fw-rule').filter({ hasText: 'Once' })).toHaveCount(1)
    expect(await writes(page)).toHaveLength(1)
  }
  /** The dialog that was filled in again: nothing before the outcome, nothing afterwards. */
  const nothing = async (page, answer) => {
    await expect(submit(page)).toHaveAccessibleDescription('Another change of this cluster is being saved.')
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-comment').press('Enter')
    answer()
    await expect(page.getByTestId('fw-refusal-why')).toHaveText('Not known whether it was saved: Add rule to webservers, cluster acme-lab.')
    await expect(page.getByTestId('fw-refusal-fix')).toHaveText('Close this and look at the current values.')
    await page.waitForTimeout(800)
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-comment').press('Enter')
    await once(page)
  }

  test('a new rule, closed while it saves and filled in again', async ({ page }) => {
    await start(page)
    const { answer, fill } = await slow(page)
    await fill()
    await nothing(page, answer)
  })

  test('the page is left while it saves, and opened again with Back', async ({ page }) => {
    await start(page)
    const { answer, fill } = await slow(page)
    await group(page, 'webservers').getByRole('link', { name: 'web1' }).click()
    await expect(tab(page)).toHaveCount(0)
    await page.goBack()
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    await fill()
    await nothing(page, answer)
  })

  test('the answer is lost while another page is open: the Network page has read afterwards, and shows the rule once', async ({ page }) => {
    await start(page)
    const { answer } = await slow(page)
    await group(page, 'webservers').getByRole('link', { name: 'web1' }).click()
    await expect(tab(page)).toHaveCount(0)
    answer()
    await expect(page.getByText('Not known whether it was saved: Add rule to webservers, cluster acme-lab')).toBeVisible()
    await page.goBack()
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    await once(page)
  })

  test('another cluster is looked at while it saves: nothing of the change is there, and back on the first the rule is there once', async ({ page }) => {
    await page.goto('/__mock/session?role=admin')
    await page.goto('/__mock/clusters?set=two')
    await hook(page, 'lab=shared&guard=ok')
    await page.goto(NET)
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    const { answer, fill } = await slow(page)
    await fill()
    await page.evaluate(() => { history.pushState({}, '', '/c/lab2/network'); dispatchEvent(new PopStateEvent('popstate')) })
    await expect(page.getByTestId('fw-cluster-off')).toBeVisible()
    await expect(dialog(page)).toHaveCount(0)
    await expect(page.getByTestId('fw-blocked')).not.toContainText('Not known whether')
    answer()
    await page.goBack()
    await expect(group(page, 'webservers')).toBeVisible()
    await expect(page.getByTestId('fw-pending')).toHaveCount(0)
    await once(page)
  })

  test('who uses what is old, the firewall new: that is not a new state, and the controls stay off', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await pick(page, 'Rule 0 of webservers', 'down')
    await page.clock.runFor(1000)
    await ready(page)
    await page.route('**/firewall/objects', async (r) => { const a = await r.fetch(); const b = await a.json(); await r.fulfill({ response: a, json: { ...b, stale: true } }) })
    await page.route(isWrite, cut)
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await page.getByTestId('fw-cancel').click()
    await page.clock.runFor(31_000)
    await expect(page.getByTestId('fw-blocked')).toContainText('The firewall was not read again after that.')
    await allOff(page)
    await page.unroute('**/firewall/objects')
    await page.clock.runFor(61_000)
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    expect(await writes(page)).toHaveLength(1)
  })

  for (const [name, more, why] of [['no answer', 'fail=silent', 'no answer came back'], ...[502, 504, 596].map((s) => [`Proxmox answered ${s}`, `fail=lost-${s}`, `Proxmox answered ${s}`])]) {
    test(`the API says that the outcome is not known, ${name}: the dialog freezes, and the change is there once`, async ({ page }) => {
      await start(page)
      await pick(page, 'Rule 0 of webservers', 'down')
      await ready(page)
      await hook(page, more)
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal-why')).toContainText(`${why}. It was not sent again. Whether the change was saved is not known.`)
      await expect(page.getByTestId('fw-refusal')).toBeFocused()
      await expect(submit(page)).toHaveCount(0)
      await page.keyboard.press('Enter')
      await expect(group(page, 'webservers').locator('[data-testid=fw-rule][data-pos="1"]')).toContainText('HTTP')
      expect(await writes(page)).toHaveLength(1)
    })
  }

  test('a new rule that is rule 0 already is not added again', async ({ page }) => {
    await start(page, { state: { groupRules: { webservers: [{ type: 'in', action: 'ACCEPT', enable: true, macro: 'HTTPS' }] } } })
    await addTo('webservers')(page)
    await page.getByTestId('fw-f-macro').selectOption('HTTPS')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.waitForTimeout(600)
    await submit(page).click({ force: true })
    expect(await writes(page)).toEqual([])
  })
})

test('with the keyboard alone: open, type, save, and the focus comes back; from a row that is gone to the button of its list', async ({ page }) => {
  await start(page)
  const menu = control(page, 'Security group webservers')
  await menu.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-do-edit')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-f-comment')).toBeFocused()
  await page.keyboard.press('Control+A')
  await page.keyboard.type('Later')
  await ready(page)
  await page.keyboard.press('Enter')
  await expect(dialog(page)).toHaveCount(0)
  await expect(menu).toBeFocused()
  for (const [name, button] of [['Rule 2 of webservers', 'fw-add-rule-webservers'], ['Entry 10.20.0.68 of suppliers', 'fw-add-ipset']]) {
    await pick(page, name, 'delete')
    await expect(page.getByTestId('fw-cancel')).toBeFocused()
    await ready(page)
    await saved(page)
    await expect(page.locator(`#${button}`)).toBeFocused()
  }
  expect(await writes(page)).toHaveLength(3)
})

const LOOKS = [
  ['group-add', (p) => p.getByTestId('fw-add-group').click()], ['group-edit', (p) => pick(p, 'Security group webservers', 'edit')], ['group-delete', (p) => pick(p, 'Security group spare', 'delete')],
  ['group-closes', async (p) => { await addTo('webservers')(p); await p.getByTestId('fw-f-action').selectOption('DROP'); await expect(p.getByTestId('fw-confirm')).toBeVisible() }],
  ['group-rule-move', (p) => pick(p, 'Rule 0 of webservers', 'down')], ['cluster-alias-edit', async (p) => { await pick(p, 'Alias partners', 'edit'); await p.getByTestId('fw-f-cidr').fill('10.20.7.0/24') }], ['cluster-entry-add', (p) => pick(p, 'IP set suppliers', 'add-entry')],
]
for (const theme of ['light', 'dark']) {
  test(`the page and every dialog are accessible and fit from 320 to 1440 px: ${theme}`, async ({ page }) => {
    test.setTimeout(120_000)
    await setTheme(page, theme)
    await start(page, { state: { vnets: { vnet1: [{ type: 'group', action: 'spare', enable: true }] } } })
    const fits = async (name) => {
      for (const width of [320, 390, 768, 1440]) {
        await page.setViewportSize({ width, height: 900 })
        await expect.poll(() => page.evaluate(() => {
          const d = document.querySelector('dialog[open]')
          return [document.documentElement.scrollWidth > innerWidth, !!d && (d.getBoundingClientRect().left < 0 || d.getBoundingClientRect().right > innerWidth)]
        }), { message: `${name} ${width}` }).toEqual([false, false])
      }
    }
    await fits('page')
    await noAxe(page)
    await page.setViewportSize({ width: 390, height: 900 })
    await noAxe(page)
    await page.setViewportSize({ width: 1440, height: 900 })
    for (const [name, open] of LOOKS.filter(([n]) => n !== 'group-delete')) {
      await open(page)
      await expect(dialog(page).getByText('Checking…')).toHaveCount(0)
      await noAxe(page)
      await fits(name)
      await page.getByTestId('fw-cancel').click()
      await expect(dialog(page)).toHaveCount(0)
    }
  })

  test(`screenshots of the cluster's objects ${theme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    await setTheme(page, theme)
    await start(page)
    const shot = async (name, full = false) => { await page.mouse.move(0, 0); await page.screenshot({ path: `docs/screenshots/firewall-${name}-${theme}.png`, fullPage: full }) }
    for (const [name, width] of [['network-edit', 1440], ['network-edit-phone', 390]]) {
      await page.setViewportSize({ width, height: 1000 })
      await page.reload()
      await expect(page.getByTestId('fw-pending')).toHaveCount(0)
      await expect(page.getByTestId('fw-guests')).toBeVisible()
      await shot(name, true)
    }
    await page.setViewportSize({ width: 1440, height: 1000 })
    for (const [name, open] of LOOKS) {
      await open(page)
      await expect(dialog(page).getByText('Checking…')).toHaveCount(0)
      await shot(name)
      if (name === 'group-closes') { await page.setViewportSize({ width: 390, height: 900 }); await page.getByTestId('fw-confirm').scrollIntoViewIfNeeded(); await shot(`${name}-phone`); await page.setViewportSize({ width: 1440, height: 1000 }) }
      await page.getByTestId('fw-cancel').click()
    }
    await hook(page, 'guard=unset')
    await page.reload()
    await expect(page.getByTestId('fw-blocked')).toBeVisible()
    await page.getByTestId('fw-blocked').scrollIntoViewIfNeeded()
    await shot('network-blocked')
  })
}

test('the fixture of this file is the one the mock serves', async ({ page }) => {
  await start(page)
  const got = (await (await page.request.get(`${API}/objects`)).json()).data
  expect(got.groups.map((g) => g.group)).toEqual(lab.objects.groups.map((g) => g.group))
})
