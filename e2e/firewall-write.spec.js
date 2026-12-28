// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2: changing a guest's firewall, in the pve build against the mock API (e2e/mock-fw02.mjs answers as
// api/tests/test_fw02_contract.py says). What reached "Proxmox" is read from the mock's list of writes.
import AxeBuilder from '@axe-core/playwright'
import { readFileSync } from 'node:fs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const lab = JSON.parse(readFileSync(new URL('../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8'))
const TAB = '/c/acme-lab/guests/251/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
/** web1 with the state of the contract test, the guard set up, and a person who may change the cluster. */
async function start(page, { role = 'admin', guard = 'ok', more = [], path = TAB } = {}) {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, `guard=${guard}&vmid=251&contract=1`)
  for (const q of more) await hook(page, q)
  await page.goto(path)
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
}
const dialog = (page) => page.getByRole('dialog')
const submit = (page) => page.getByTestId('fw-submit')
const fact = (page, key) => page.getByTestId('fw-facts').locator(`tr[data-fact="${key}"]`)
const after = (page) => fact(page, 'filters').getByRole('cell').last()
async function pick(page, menu, action) {
  await page.getByRole('button', { name: `${menu}: actions`, exact: true }).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}
const saved = async (page) => { await submit(page).click(); await expect(dialog(page)).toHaveCount(0) }
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
// Colours are measured when they have settled: buttons change theirs over 150 ms
const noAxe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
const RULE = { type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: null, source: null, dest: null, sport: null, dport: null, iface: null, log: null, comment: null }
const digests = async (page) => {
  const d = (await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()).data
  return { options: d.options.digest, rules: d.rules[0]?.digest ?? null, aliases: d.aliases[0].digest, ipsets: d.ipsets[0].digest, set: d.ipsets.find((s) => s.name === 'members').entries_digest }
}

// label, how to open the dialog, what to fill in, the write it must send (method, path, body without digest), which digest, a line of the facts
const OPS = [
  ['options', (p) => p.getByTestId('fw-edit-options').click(), (p) => p.getByTestId('fw-opt-policy_in').selectOption('REJECT'), 'PUT', '/options', { set: { policy_in: 'REJECT' }, unset: [] }, 'options', ['policy_in', 'Policy inDROPREJECT']],
  ['rule_add', (p) => p.getByTestId('fw-add-rule').click(), async (p) => {
    await expect(submit(p)).toHaveText('Add as rule 0')
    await p.getByTestId('fw-f-proto').selectOption('tcp')
    await p.getByTestId('fw-f-dport').fill('443')
    await p.getByTestId('fw-f-source').selectOption('+dc/management')
    await p.getByTestId('fw-f-iface').selectOption('net0')
  }, 'POST', '/rules', { rule: { ...RULE, proto: 'tcp', dport: '443', source: '+dc/management', iface: 'net0' } }, 'rules', ['source', 'Source—+dc/management']],
  ['rule_add a group', (p) => p.getByTestId('fw-add-rule').click(), async (p) => {
    await p.getByTestId('fw-f-type').selectOption('group')
    await expect(submit(p)).toHaveAccessibleDescription('Choose a security group.')
    await p.getByTestId('fw-f-group').selectOption('backup-clients')
  }, 'POST', '/rules', { rule: { ...RULE, type: 'group', action: 'backup-clients' } }, 'rules', ['type', 'Type—Group']],
  ['rule_edit', (p) => pick(p, 'Rule 1', 'edit'), (p) => p.getByTestId('fw-f-comment').fill('Monitoring'), 'PUT', '/rules/1', { rule: { ...RULE, macro: 'Ping', comment: 'Monitoring' } }, 'rules', ['comment', 'Comment—Monitoring']],
  ['rule off', (p) => pick(p, 'Rule 1', 'toggle'), null, 'PUT', '/rules/1', { rule: { ...RULE, macro: 'Ping', enable: false } }, 'rules', ['enable', 'OnYesNo']],
  ['rule_move down', (p) => pick(p, 'Rule 0', 'down'), null, 'POST', '/rules/0/move', { to: 1 }, 'rules', ['to', 'Position01']],
  ['rule_move up', (p) => pick(p, 'Rule 1', 'up'), null, 'POST', '/rules/1/move', { to: 0 }, 'rules', ['to', 'Position10']],
  ['rule_delete', (p) => pick(p, 'Rule 1', 'delete'), null, 'DELETE', '/rules/1', {}, 'rules', ['rule', 'Rule 1In the listDeleted']],
  ['alias_add', (p) => p.getByTestId('fw-add-alias').click(), async (p) => { await p.getByTestId('fw-f-name').fill('Cache'); await p.getByTestId('fw-f-cidr').fill('10.20.0.90') }, 'POST', '/aliases', { name: 'cache', cidr: '10.20.0.90', comment: null }, 'aliases', ['name', 'Name—cache']],
  ['alias_edit', (p) => pick(p, 'Alias spare', 'edit'), (p) => p.getByTestId('fw-f-name').fill('front'), 'PUT', '/aliases/spare', { cidr: '10.20.0.81', comment: null, rename: 'front' }, 'aliases', ['name', 'Namesparefront']],
  ['alias_delete', (p) => pick(p, 'Alias spare', 'delete'), (p) => p.getByTestId('fw-confirm').fill('spare'), 'DELETE', '/aliases/spare', { confirm: 'spare' }, 'aliases', ['name', 'Alias10.20.0.81Deleted']],
  ['ipset_add', (p) => p.getByTestId('fw-add-ipset').click(), (p) => p.getByTestId('fw-f-name').fill('office'), 'POST', '/ipsets', { name: 'office', comment: null }, 'ipsets', ['name', 'Name—office']],
  ['ipset_edit', (p) => pick(p, 'IP set zspare', 'edit'), (p) => p.getByTestId('fw-f-comment').fill('Old'), 'PUT', '/ipsets/zspare', { comment: 'Old' }, 'ipsets', ['comment', 'CommentNot usedOld']],
  ['ipset_delete', (p) => pick(p, 'IP set zspare', 'delete'), (p) => p.getByTestId('fw-confirm').fill('zspare'), 'DELETE', '/ipsets/zspare', { confirm: 'zspare' }, 'ipsets', ['name', 'IP setIn the listDeleted']],
  ['entry_add', (p) => pick(p, 'IP set members', 'add-entry'), (p) => p.getByTestId('fw-f-cidr-text').fill('10.20.0.77'), 'POST', '/ipsets/members/entries', { cidr: '10.20.0.77', nomatch: false, comment: null }, 'set', ['cidr', 'Address—10.20.0.77']],
  ['entry_edit', (p) => pick(p, 'Entry 10.20.1.0/24 of members', 'edit'), (p) => p.getByTestId('fw-f-nomatch').selectOption('nomatch'), 'PUT', '/ipsets/members/entries', { cidr: '10.20.1.0/24', nomatch: true, comment: 'Second' }, 'set', ['nomatch', 'MatchIn the setExcluded (nomatch)']],
  ['entry_delete', (p) => pick(p, 'Entry 10.20.0.68 of members', 'delete'), null, 'DELETE', '/ipsets/members/entries', { cidr: '10.20.0.68' }, 'set', ['cidr', 'EntryIn the setDeleted']],
]

test.describe('every change', () => {
  for (const [label, open, fill, method, path, body, digest, [key, line]] of OPS) {
    test(`${label}: checked first, the facts, one write`, async ({ page }) => {
      await start(page)
      const before = await digests(page)
      const checks = []
      page.on('request', (r) => { if (r.url().endsWith('/firewall/check')) checks.push(r.postDataJSON()) })
      await open(page)
      await expect(dialog(page)).toContainText('web1')
      await fill?.(page)
      await expect(fact(page, key)).toHaveText(line)
      await expect(after(page)).toHaveText('Filtering')
      await ready(page)
      expect(await writes(page)).toEqual([])
      expect(checks.length).toBeGreaterThan(0)
      const { confirm: _typed, ...asked } = body
      expect(checks.at(-1)).toMatchObject({ digest: before[digest], ...asked })
      await saved(page)
      expect(await writes(page)).toEqual([{ method, path: `/vms/node1/251/firewall${path}`, body: { digest: before[digest], ...body } }])
      await expect(page.getByRole('status').filter({ hasText: 'Saved:' })).toBeVisible()
    })
  }

  test('the page shows the new state after a change, without a reload', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'toggle')
    await ready(page)
    await saved(page)
    await expect(page.locator('[data-testid=fw-rule][data-pos="1"] [data-cell=status]')).toContainText('the rule is switched off')
    await page.getByRole('button', { name: 'Rule 1: actions' }).click()
    await expect(page.getByTestId('fw-do-toggle')).toHaveText('Turn on…')
  })

  test('a rule of a type that the API does not take can be moved and deleted, and not edited or turned off: the menu says why', async ({ page }) => {
    await page.route('**/vms/node1/251/firewall', async (r) => {
      const a = await r.fetch()
      const b = await a.json()
      b.data.rules[1].type = 'forward'
      await r.fulfill({ response: a, json: b })
    })
    await start(page)
    await page.getByRole('button', { name: 'Rule 1: actions', exact: true }).click()
    for (const what of ['edit', 'toggle']) {
      await expect(page.getByTestId(`fw-do-${what}`)).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId(`fw-do-${what}`)).toContainText('Not a type of rule that a guest can have')
    }
    await expect(page.getByTestId('fw-do-delete')).not.toHaveAttribute('aria-disabled', 'true')
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: 'Rule 0: actions', exact: true }).click()
    await expect(page.getByTestId('fw-do-toggle')).not.toHaveAttribute('aria-disabled', 'true')
  })

  test('a macro takes the protocol and ports away; a group takes all but interface and comment', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-proto').selectOption('tcp')
    await expect(page.getByTestId('fw-f-dport')).toBeVisible()
    await page.getByTestId('fw-f-macro').selectOption('HTTPS')
    for (const k of ['proto', 'sport', 'dport']) await expect(page.getByTestId(`fw-f-${k}`)).toHaveCount(0)
    await page.getByTestId('fw-f-type').selectOption('group')
    for (const k of ['action', 'macro', 'source', 'dest', 'log']) await expect(page.getByTestId(`fw-f-${k}`)).toHaveCount(0)
  })

  test('an ICMP type stays and is shown', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=icmp&pos=1'] })
    await pick(page, 'Rule 1', 'edit')
    await expect(page.getByTestId('fw-f-icmp')).toContainText('echo-request')
    await page.getByTestId('fw-f-proto').selectOption('tcp')
    await expect(page.getByTestId('fw-field-error')).toContainText('this rule has an ICMP type, which stays')
  })

  test('the first rule cannot go up, the last not down, and a set with entries is not deleted: the menu says why', async ({ page }) => {
    await start(page)
    const off = async (menu, action, why) => {
      await page.getByRole('button', { name: `${menu}: actions` }).click()
      await expect(page.getByTestId(`fw-do-${action}`)).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId(`fw-do-${action}`)).toContainText(why)
      await page.keyboard.press('Escape')
    }
    await off('Rule 0', 'up', 'It is the first')
    await off('Rule 1', 'down', 'It is the last')
    await off('IP set members', 'delete', 'Remove its entries first')
  })
})

test.describe('the name to type', () => {
  for (const [what, elsewhere, open] of [
    ['the last ACCEPT rule deleted', 'one-rule', (p) => pick(p, 'Rule 0', 'delete')],
    ['the last ACCEPT rule turned off', 'one-rule', (p) => pick(p, 'Rule 0', 'toggle')],
    ['options with no ACCEPT rule', 'open-policy', async (p) => { await p.getByTestId('fw-edit-options').click(); await p.getByTestId('fw-opt-policy_in').selectOption('DROP') }],
  ]) {
    test(`${what}: "No inbound connection will be accepted", and the guest's name`, async ({ page }) => {
      await start(page, { more: [`vmid=251&elsewhere=${elsewhere}`] })
      await open(page)
      await expect(fact(page, 'closed')).toContainText('No inbound connection will be accepted')
      await expect(fact(page, 'closed')).toContainText('Policy in DROP, 0 ACCEPT rules')
      await expect(submit(page)).toHaveAccessibleDescription('Type web1 above to confirm.')
      await submit(page).click({ force: true })
      await expect(page.getByTestId('fw-confirm')).toBeFocused()
      await page.getByTestId('fw-confirm').fill('web')
      await submit(page).click({ force: true })
      expect(await writes(page)).toEqual([])
      await page.getByTestId('fw-confirm').fill('web1')
      await ready(page)
      await saved(page)
      const [w, ...rest] = await writes(page)
      expect(rest).toEqual([])
      expect(w.body.confirm).toBe('web1')
    })
  }

  // what a rule names can close the guest as well as the rule. [what, state, open, fill in, method, path, the fact of the change, the rule that closes it]
  for (const [what, elsewhere, open, fill, method, path, body, by] of [
    ['the last entry of the only IP set that is let in, deleted', 'only-members', (p) => pick(p, 'Entry 10.20.1.0/24 of members', 'delete'), null, 'DELETE', '/ipsets/members/entries', { cidr: '10.20.1.0/24' }, null],
    ['the same entry excluded (nomatch)', 'only-members', (p) => pick(p, 'Entry 10.20.1.0/24 of members', 'edit'), (p) => p.getByTestId('fw-f-nomatch').selectOption('nomatch'), 'PUT', '/ipsets/members/entries', { cidr: '10.20.1.0/24', nomatch: true }, null],
    ['the other half of IPv4 in an IP set that is dropped', 'drops', (p) => pick(p, 'IP set zspare', 'add-entry'), (p) => p.getByTestId('fw-f-cidr-text').fill('128.0.0.0/1'), 'POST', '/ipsets/zspare/entries', { cidr: '128.0.0.0/1' }, 0],
    ['an alias that is dropped, now 0.0.0.0/0', 'drops', (p) => pick(p, 'Alias spare', 'edit'), (p) => p.getByTestId('fw-f-cidr').fill('0.0.0.0/0'), 'PUT', '/aliases/spare', { cidr: '0.0.0.0/0' }, 1],
  ]) {
    test(`${what}: the guest's name is asked for and sent`, async ({ page }) => {
      await start(page, { more: [`vmid=251&elsewhere=${elsewhere}`] })
      await open(page)
      await expect(dialog(page)).toBeVisible()
      await fill?.(page)
      await expect(fact(page, 'closed')).toContainText('No inbound connection will be accepted')
      if (by !== null) await expect(page.getByTestId('fw-closed-by')).toHaveText(`Closed by rule ${by} of the list after the change`)
      await expect(submit(page)).toHaveAccessibleDescription('Type web1 above to confirm.')
      await submit(page).click({ force: true })
      await expect(page.getByTestId('fw-confirm')).toBeFocused()
      expect(await writes(page)).toEqual([])
      await page.getByTestId('fw-confirm').fill('web1')
      await ready(page)
      await noAxe(page)
      await saved(page)
      const [w, ...rest] = await writes(page)
      expect(rest).toEqual([])
      expect([w.method, w.path]).toEqual([method, `/vms/node1/251/firewall${path}`])
      expect(w.body).toMatchObject({ ...body, confirm: 'web1' })
    })
  }

  test('an alias or an entry that closes nothing: no name is asked for, and none is sent', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=drops'] })
    await pick(page, 'Alias spare', 'edit')
    await page.getByTestId('fw-f-cidr').fill('10.20.0.82')
    await ready(page)
    await expect(page.getByTestId('fw-confirm')).toHaveCount(0)
    await saved(page)
    expect((await writes(page)).map((w) => 'confirm' in w.body)).toEqual([false])
  })

  test('a new name that a rule has without a scope: refused, with what it means now and how to fix it', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=bare'] })
    for (const [add, name, rule, means] of [['fw-add-alias', 'office', 0, 'the cluster\'s alias'], ['fw-add-ipset', 'printers', 1, 'the cluster\'s IP set'], ['fw-add-ipset', 'vnet1-all', 2, 'SDN\'s IP set']]) {
      await page.getByTestId(add).click()
      await page.getByTestId('fw-f-name').fill(name)
      if (add === 'fw-add-alias') await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
      await expect(dialog(page)).toContainText(`The name is used by rule ${rule}. There it means ${means}, and would mean this guest's instead.`)
      await expect(dialog(page)).toContainText('Choose another name, or change what uses it first.')
      await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
      await page.getByTestId('fw-f-name').fill('another')
      await ready(page)
      await page.getByTestId('fw-cancel').click()
    }
    expect(await writes(page)).toEqual([])
  })

  test('a guest that is closed already is not asked again: "as before", and the change is saved', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=no-rules'] })
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-macfilter').selectOption('on')
    await expect(fact(page, 'closed')).toContainText('No inbound connection is accepted, as before')
    await expect(fact(page, 'closed')).toContainText('Policy in DROP, 0 ACCEPT rules that open')
    await expect(page.getByTestId('fw-confirm')).toHaveCount(0)
    await page.getByTestId('fw-opt-policy_in').selectOption('ACCEPT') // this opens it
    await ready(page)
    await expect(fact(page, 'closed')).toHaveCount(0)
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await expect(fact(page, 'closed')).toContainText('Policy in REJECT')
    await ready(page)
    await saved(page)
    expect((await writes(page)).map((w) => w.body.confirm ?? null)).toEqual([null])
    // the first rule that lets something in, and then its deletion: that closes the guest, and the name is asked for
    await page.getByTestId('fw-add-rule').click()
    await ready(page)
    await expect(fact(page, 'closed')).toHaveCount(0)
    await saved(page)
    await pick(page, 'Rule 0', 'delete')
    await expect(fact(page, 'closed')).toContainText('No inbound connection will be accepted')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
  })

  test('a NIC without the firewall flag: the chip and a line under it name it, before the name is typed and "as before"', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=one-rule&nics=second'] })
    const left = page.getByTestId('fw-not-filtered')
    await pick(page, 'Rule 0', 'delete')
    await expect(fact(page, 'closed')).toContainText('No inbound connection will be accepted on the filtered NICs')
    await expect(left).toHaveText('Not filtered: net1')
    await expect(submit(page)).toHaveAccessibleDescription('Type web1 above to confirm.')
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await saved(page)
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-macfilter').selectOption('on')
    await expect(fact(page, 'closed')).toContainText('No inbound connection is accepted on the filtered NICs, as before')
    await expect(left).toHaveText('Not filtered: net1')
    await expect(page.getByTestId('fw-confirm')).toHaveCount(0)
    await page.getByTestId('fw-cancel').click()
    for (const [nics, text] of [['three', 'Not filtered: net0, net2, net10'], ['off', 'Not filtered: net0'], ['unread', null], ['none', null], ['as-read', null]]) {
      await hook(page, `vmid=251&elsewhere=one-rule&nics=${nics}`)
      await page.reload()
      await pick(page, 'Rule 0', 'delete')
      const once = ['off', 'unread', 'none'].includes(nics) // nothing is filtered, or that is not known
      await expect(fact(page, 'closed')).toContainText(once ? 'No inbound connection would be accepted once it filters' : `No inbound connection will be accepted${text ? ' on the filtered NICs' : ''}`)
      if (text) await expect(left).toHaveText(text)
      else { await expect(left).toHaveCount(0); await expect(fact(page, 'closed')).not.toContainText('filtered') }
      await page.getByTestId('fw-cancel').click()
    }
  })

  test('the cluster\'s firewall is off: "once it filters", the name as before, and "as before"', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=one-rule&cluster_fw=off&nics=second'] })
    await pick(page, 'Rule 0', 'delete')
    await expect(after(page)).toContainText('the cluster firewall is off')
    await expect(fact(page, 'closed')).toContainText('No inbound connection would be accepted on the filtered NICs once it filters')
    await expect(fact(page, 'closed')).not.toContainText('as before')
    await expect(page.getByTestId('fw-not-filtered')).toHaveText('Not filtered: net1')
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await saved(page)
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-macfilter').selectOption('on')
    await expect(fact(page, 'closed')).toContainText('No inbound connection would be accepted on the filtered NICs once it filters, as before')
    await expect(page.getByTestId('fw-confirm')).toHaveCount(0)
  })

  test('"Really filtering" says of a guest with a NIC that is not filtered the same under Now and After', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=one-rule&nics=second'] })
    await pick(page, 'Rule 0', 'delete')
    const cells = fact(page, 'filters').getByRole('cell')
    for (const i of [0, 1]) {
      await expect(cells.nth(i)).toContainText('Filtering on 1 of 2 NICs')
      await expect(cells.nth(i)).toContainText('not on net1: no firewall flag')
    }
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&nics=as-read')
    await page.reload()
    await pick(page, 'Rule 0', 'delete')
    for (const i of [0, 1]) await expect(cells.nth(i)).toHaveText('Filtering')
  })

  test('the NICs of the 409, when the write says that the name is needed after all', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=one-rule&nics=second'] })
    await pick(page, 'Rule 0', 'delete')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&elsewhere=twins')
    await page.reload()
    await pick(page, 'Rule 1', 'delete')
    await ready(page)
    const inbound_after = { policy_in: 'DROP', accept_rules: [], closed_by: null, filters_now: true, why: [], unfiltered_nics: ['net1'] }
    await page.route('**/firewall/rules/1', (r) => r.fulfill({ status: 409, json: { error: 'confirm_needed', detail: 'd', was_closed: false, inbound_after } }), { times: 1 })
    await submit(page).click()
    await expect(page.getByTestId('fw-not-filtered')).toHaveText('Not filtered: net1')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
  })

  test('an alias of a closed guest says nothing about connections', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=no-rules'] })
    await page.getByTestId('fw-add-alias').click()
    await page.getByTestId('fw-f-name').fill('cache')
    await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
    await ready(page)
    await expect(fact(page, 'closed')).toHaveCount(0)
  })

  test('an alias that a rule names: an address of the other IP version is refused with the reason, one of the same is saved', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=use-spare'] })
    await pick(page, 'Alias spare', 'edit')
    await page.getByTestId('fw-f-cidr').fill('2001:db8::81')
    const box = page.getByTestId('fw-refusal')
    await expect(box).toContainText('It is used by rule 0. A rule that names it would mix IPv4 and IPv6.')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
    await page.getByTestId('fw-f-cidr').fill('10.20.0.99')
    await ready(page)
    await expect(box).toHaveCount(0)
    await saved(page)
    expect((await writes(page)).map((w) => w.body.cidr)).toEqual(['10.20.0.99'])
  })

  test('an alias asks for its own name, not the guest\'s', async ({ page }) => {
    await start(page)
    await pick(page, 'Alias spare', 'delete')
    await expect(submit(page)).toHaveAccessibleDescription('Type spare above to confirm.')
    await page.getByTestId('fw-confirm').fill('web1')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await expect(fact(page, 'closed')).toHaveCount(0)
  })

  test('the write says that the name is needed after all: the field appears, and nothing was sent', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    await ready(page)
    const inbound_after = { policy_in: 'DROP', accept_rules: [], filters_now: true, why: [] }
    await page.route('**/firewall/rules/1', (r) => r.fulfill({ status: 409, json: { error: 'confirm_needed', detail: 'd', inbound_after } }), { times: 1 })
    await submit(page).click()
    await expect(fact(page, 'closed')).toContainText('0 ACCEPT rules')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
    expect(await writes(page)).toEqual([])
  })
})

// name, hooks once the dialog is open, chip, why, fix. `write`: only the write is refused, the check passes
const REFUSED = [
  ['guard not set', ['guard=unset'], 'Lockout guard: not set up', 'The lockout guard is not set up for this cluster', 'Set firewall_guard.console_sources'],
  ['the guest Overvisor runs on', ['vmid=251&case=console'], 'Lockout guard: the guest Overvisor runs on', 'it has the address 10.20.0.50', 'Change this guest\'s firewall in Proxmox.'],
  ['no guest agent', ['vmid=251&case=agent'], 'Lockout guard: cannot tell whether Overvisor runs here', 'guest agent: not running', 'Start the guest agent in the guest, state where Overvisor runs with firewall_guard.console_guest in clusters.json (docs/CONFIG.md), or change its firewall in Proxmox.'],
  ['a node is offline', ['cluster=offline'], 'Lockout guard: cluster not complete', 'Offline: node3.', 'Bring every node back online and try again, or change this guest\'s firewall in Proxmox.'],
  ['not quorate', ['cluster=no-quorum'], 'Lockout guard: cluster not complete', 'The cluster is not quorate.', 'Bring every node back online, then try again.'],
  ['the answers about the cluster contradict themselves', ['cluster=contradicts'], 'Lockout guard: cluster not complete', 'It could not be read whether the cluster is quorate and every node is online.', 'Check the cluster\'s state in Proxmox, then try again.'],
  ['fewer nodes are listed than counted', ['cluster=count'], 'Lockout guard: cluster not complete', 'Proxmox says that the cluster has 5 nodes, but lists 4 of them.', 'Check the cluster\'s state in Proxmox, then try again.'],
  ['a guest is left on a node that is gone', ['cluster=left-guest'], 'Lockout guard: cluster not complete', 'Proxmox lists guest 260 on node9, but the cluster has no node of that name.', 'If node9 was removed from the cluster, its guests\' files are still in /etc/pve/nodes/node9: in Proxmox, move them to another node or delete them. If node9 has just joined, wait a moment and try again.'],
  ['a node that is gone is listed', ['cluster=left-node'], 'Lockout guard: cluster not complete', 'Proxmox lists the node node9, but the cluster has no node of that name.', 'If node9 was removed from the cluster'],
  ['console_guest names no guest', ['console_guest=104'], 'Lockout guard: the guest named for Overvisor', 'clusters.json says that Overvisor runs on guest 104, but this cluster has no guest with that number.', 'Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API.'],
  ['the stated guest is stopped', ['console_guest=252&stated=stopped'], 'Lockout guard: the guest named for Overvisor', 'clusters.json says that Overvisor runs on guest 252, but that guest is stopped.', 'Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API.'],
  ['the stated guest is paused', ['console_guest=252&stated=paused'], 'Lockout guard: the guest named for Overvisor', 'clusters.json says that Overvisor runs on guest 252, but that guest does not run now: its state is paused.', 'Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API.'],
  ['the stated guest is a template', ['console_guest=901'], 'Lockout guard: the guest named for Overvisor', 'clusters.json says that Overvisor runs on guest 901, but that guest is a template.', 'Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API.'],
  ['the stated guest was not read', ['console_guest=252&stated=unread'], 'Lockout guard: the guest named for Overvisor', 'clusters.json says that Overvisor runs on guest 252, but it could not be read whether that guest runs.', 'Check guest 252 in Proxmox and try again. If Overvisor does not run on it: correct firewall_guard.console_guest'],
  ['this is the stated guest', ['console_guest=251'], 'Lockout guard: the guest Overvisor runs on', 'clusters.json says that Overvisor runs on this guest.', 'Change this guest\'s firewall in Proxmox.'],
  ['another guest is stated', ['vmid=251&case=console&console_guest=252'], 'Lockout guard: the guest Overvisor runs on', 'This guest has Overvisor\'s address 10.20.0.50, but clusters.json says that Overvisor runs on guest 252.', 'Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change this guest\'s firewall in Proxmox.'],
  ['outside is stated', ['vmid=251&case=console&console_guest=outside'], 'Lockout guard: the guest Overvisor runs on', 'but clusters.json says that Overvisor runs outside this cluster.', 'Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change this guest\'s firewall in Proxmox.'],
  ['no node answers', ['fail=unreachable'], 'Cluster not reachable', 'Nothing was sent', 'Check the network'],
  ['locked', ['vmid=251&case=locked'], 'Guest is locked', 'The guest is locked (backup)', 'Wait until the task has ended'],
  ['Proxmox cannot be read', ['fail=read'], 'Proxmox could not be read', 'Nothing was sent', 'Check again'],
  ['too many checks', ['fail=limit'], 'Too many requests', 'Too many checks in a minute', 'Wait a moment'],
  ['Proxmox refuses', ['fail=refuse'], 'Proxmox refused', 'disk full', 'Correct what Proxmox names', true],
  ['Proxmox names a parameter', ['fail=names'], 'Proxmox refused', 'cidr: no', 'Correct what Proxmox names', true],
  ['Proxmox refuses the ops token', ['fail=token'], 'Ops token', 'Proxmox refused Overvisor\'s token (403). Nothing was saved.', 'VM.Config.Network', true],
  ['too many changes', ['fail=busy'], 'Too many requests', 'More than 30 changes in a minute', 'Wait a moment, then try again.', true],
  ['no node answers the write', ['fail=unreachable'], 'Cluster not reachable', 'Nothing was sent', 'Check the network', true],
  ['no answer from Proxmox', ['fail=silent'], 'No answer', 'It was not sent again', 'Look at the values on the page', true],
  ['Proxmox answers 500 after saving', ['fail=saved-500'], 'Not known: Proxmox answered with an error', 'Proxmox answered 500 (disk full), and this guest\'s firewall is not what it was before.', 'Look at the values on the page', true],
  ['Proxmox answers 500 and is not read again', ['fail=refuse-unread'], 'Not known: Proxmox answered with an error', 'firewall could not be read again. It was not sent again. Whether the change was saved is not known.', 'Look at the values on the page', true],
  ['Proxmox says that the digest is old', ['fail=old-digest'], 'Changed in the meantime', 'Nothing was saved.', 'Look at the current values', true],
  ['the audit log cannot be written', ['fail=audit'], 'Audit log', 'nothing was sent to Proxmox', 'Check the disk space', true],
]
const refused = async (page, chip, why, fix) => {
  const box = page.getByTestId('fw-refusal')
  await expect(box).toContainText(chip)
  if (chip.startsWith('Lockout guard')) await expect(box.getByText(chip, { exact: true })).toBeVisible()
  await expect(page.getByTestId('fw-refusal-why')).toContainText(why)
  await expect(page.getByTestId('fw-refusal-fix')).toContainText(fix)
}
test.describe('every refusal says which check, why and how to fix it', () => {
  for (const [name, hooks, chip, why, fix, write] of REFUSED) {
    test(name, async ({ page }) => {
      await start(page)
      if (!write) for (const q of hooks) await hook(page, q)
      await page.getByTestId('fw-add-alias').click()
      await page.getByTestId('fw-f-name').fill('cache')
      await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
      if (write) {
        await ready(page)
        for (const q of hooks) await hook(page, q)
        await submit(page).click()
      }
      await refused(page, chip, why, fix)
      await expect(page.getByTestId('fw-f-name')).toHaveValue('cache')
      if (write) return
      await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
      await submit(page).click({ force: true })
      expect(await writes(page)).toEqual([])
      // the reason is gone: asking again is one button, and the input is still there
      await hook(page, 'guard=ok&vmid=251&case=none&fail=none&cluster=none&console_guest=none&stated=none')
      await page.getByTestId('fw-check-again').click()
      await ready(page)
    })
  }

  test('the values: each error under its field, and nothing sent', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-proto').selectOption('tcp')
    await page.getByTestId('fw-f-dport').fill('99999')
    await expect(page.getByTestId('fw-f-dport')).toHaveAccessibleDescription('ports from 1 to 65535 or ranges like 8000:8010, separated by commas')
    await expect(submit(page)).toHaveAccessibleDescription('Correct the marked values first.')
    await submit(page).click({ force: true })
    await expect(page.getByTestId('fw-f-dport')).toBeFocused()
    await page.getByTestId('fw-f-dport').fill('443')
    await ready(page)
    await expect(page.getByTestId('fw-field-error')).toHaveCount(0)
    expect(await writes(page)).toEqual([])
  })

  test('still used: by which rule and which entry', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=use-spare'] })
    await pick(page, 'Alias spare', 'delete')
    await refused(page, 'Still used', 'rule 0; IP set members, entry guest/spare', 'Change or delete what uses it first')
  })

  // answers that the state of the page does not lead to: the dialog has to say them all the same
  for (const [name, status, body, chip, why, fix] of [
    ['not empty', 409, { error: 'not_empty', detail: 'd', entries: 3 }, 'Not empty', 'still has 3 entries', 'Remove its entries first'],
    ['moved', 409, { error: 'moved', detail: 'Guest 251 moved to node3', node: 'node3' }, 'Guest has moved', 'moved to node3', 'open the tab again'],
    ['not found', 404, { error: 'not_found', detail: 'This guest has no IP set of that name' }, 'Not found', 'no IP set of that name', 'look at the list'],
    ['backend', 409, { error: 'lockout_guard', detail: 'd', check: 'backend_unverified', reason: 'The guest\'s node uses the nftables firewall.', fix: 'Change this guest\'s firewall in Proxmox.' }, 'Lockout guard: firewall backend', 'nftables', 'in Proxmox'],
    ['viewer', 403, { error: 'forbidden', detail: 'Needs overvisor-admins' }, 'Not allowed', 'Needs overvisor-admins', 'Ask somebody'],
    ['no header', 403, { error: 'csrf', detail: 'Missing X-Overvisor-Intent header' }, 'Not allowed', 'Missing X-Overvisor-Intent header', 'Reload the page'],
    ['no ops token', 503, { error: 'writes_not_configured', detail: 'Writes not configured: the ops token is not installed' }, 'Ops token', 'not installed', 'Add an ops token'],
    ['signed out', 401, { error: 'unauthenticated', detail: 'missing token' }, 'Signed out', 'missing token', 'sign in'],
    ['bad request', 400, { error: 'bad_request', detail: 'not a name of an alias or IP set' }, 'Refused', 'not a name', 'try again'],
  ]) {
    test(`from the check: ${name}`, async ({ page }) => {
      await start(page)
      await page.route('**/firewall/check', (r) => r.fulfill({ status, json: body }))
      await pick(page, 'IP set zspare', 'delete')
      await refused(page, chip, why, fix)
      await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    })
  }

  test('the wrong name at the write, and the API gone', async ({ page }) => {
    await start(page)
    await pick(page, 'Alias spare', 'delete')
    await page.getByTestId('fw-confirm').fill('spare')
    await ready(page)
    await page.route('**/firewall/aliases/spare', (r) => r.fulfill({ status: 409, json: { error: 'confirm_mismatch', detail: 'Type the name (spare) to confirm' } }), { times: 1 })
    await submit(page).click()
    await refused(page, 'Name to confirm', 'Type the name (spare)', 'exactly')
    await page.route('**/firewall/aliases/spare', (r) => r.abort(), { times: 1 })
    await submit(page).click()
    await refused(page, 'Overvisor\'s API', 'not known', 'before you try again')
  })
})

test.describe('changed in the meantime', () => {
  test('found by the check: the dialog says so, reads again, keeps the input and follows the rule to its new number', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'edit')
    await page.getByTestId('fw-f-comment').fill('Mine')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=insert')
    await page.getByTestId('fw-f-log').selectOption('info')
    await expect(page.getByTestId('fw-changed')).toContainText('was changed in the meantime')
    await expect(dialog(page)).toContainText('Edit rule 2: web1')
    await expect(page.getByTestId('fw-f-comment')).toHaveValue('Mine')
    await expect(page.getByTestId('fw-f-log')).toHaveValue('info')
    await ready(page)
    await expect(page.getByTestId('fw-refusal')).toHaveCount(0)
    await saved(page)
    expect((await writes(page)).map((w) => w.path)).toEqual(['/vms/node1/251/firewall/rules/2'])
  })

  test('found by the write: nothing is saved, and the same button works on the current values', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-dhcp').selectOption('on')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=options')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toBeVisible()
    await expect(page.getByTestId('fw-opt-policy_out')).toHaveValue('REJECT')
    await expect(page.getByTestId('fw-opt-dhcp')).toHaveValue('on')
    expect(await writes(page)).toEqual([])
    await ready(page)
    await saved(page)
    expect((await writes(page))[0].body).toMatchObject({ set: { dhcp: true }, unset: [] })
  })

  test('the rule itself is gone: the dialog cannot send anything', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'edit')
    await page.getByTestId('fw-f-comment').fill('Mine')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=delete&pos=1')
    await submit(page).click()
    await expect(page.getByTestId('fw-gone')).toContainText('changed or deleted in the meantime')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
  })
})

test.describe('nothing can be changed', () => {
  for (const [name, opts, why, fix] of [
    ['the guard is not set', { guard: 'unset' }, 'The lockout guard is not set up for this cluster', 'Set firewall_guard.console_sources'],
    ['a viewer', { role: 'viewer' }, 'Needs overvisor-admins', null],
    ['no ops token', { role: 'admin-nowrites' }, 'the ops token is not installed', 'Add an ops token'],
    ['the guest Overvisor runs on', { more: ['vmid=251&case=console'] }, 'Overvisor runs on this guest', 'in Proxmox'],
    ['no guest agent', { more: ['vmid=251&case=agent'] }, 'cannot tell whether it runs on this guest', 'Start the guest agent'],
    ['a node is offline', { more: ['cluster=offline'] }, 'Offline: node3.', 'Bring every node back online'],
    ['console_guest names no guest', { more: ['console_guest=104'] }, 'this cluster has no guest with that number', 'Correct firewall_guard.console_guest for this cluster in clusters.json'],
    ['the stated guest is stopped', { more: ['console_guest=252&stated=stopped'] }, 'guest 252, but that guest is stopped.', 'Correct firewall_guard.console_guest for this cluster in clusters.json'],
    ['the stated guest is paused', { more: ['console_guest=252&stated=paused'] }, 'guest 252, but that guest does not run now: its state is paused.', 'Correct firewall_guard.console_guest for this cluster in clusters.json'],
    ['the answers about the cluster contradict themselves', { more: ['cluster=contradicts'] }, 'It could not be read whether the cluster is quorate and every node is online.', 'Check the cluster\'s state in Proxmox'],
    ['this is the stated guest', { more: ['console_guest=251'] }, 'clusters.json says that Overvisor runs on this guest.', 'in Proxmox'],
  ]) {
    test(`${name}: every control is off, and one row says why`, async ({ page }) => {
      await start(page, opts)
      const row = page.getByTestId('fw-blocked')
      await expect(row).toHaveCount(1)
      await expect(row).toContainText('Read only')
      await expect(row).toContainText(why, { ignoreCase: true })
      if (fix) await expect(row).toContainText(fix)
      const buttons = page.getByTestId('vm-firewall').getByRole('button').filter({ hasNotText: 'Not active only' })
      const n = await buttons.count()
      expect(n).toBe(4 + 2 + 2 + 3 + 4) // sections, rules, aliases, IP sets, their entries
      for (let i = 0; i < n; i++) {
        await expect(buttons.nth(i)).toHaveAttribute('aria-disabled', 'true')
        await buttons.nth(i).click({ force: true })
      }
      await expect(dialog(page)).toHaveCount(0)
      await expect(page.getByRole('menu')).toHaveCount(0)
      expect(await writes(page)).toEqual([])
    })
  }

  test('without a guest agent, but the admin has stated where Overvisor runs: the guest can be changed', async ({ page }) => {
    for (const where of ['252', 'outside']) {
      await start(page, { more: [`vmid=251&case=agent&console_guest=${where}`] })
      await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
      await pick(page, 'Rule 1', 'delete')
      await ready(page)
    }
  })

  test('a guest on an nftables node; the Network page has only controls that are off, and the node page has none', async ({ page }) => {
    await start(page, { path: '/c/acme-lab/guests/227/firewall' })
    await expect(page.getByTestId('fw-blocked')).toContainText('uses the nftables firewall')
    await page.goto('/c/acme-lab/nodes/node1')
    const node = page.getByTestId('node-firewall')
    await expect(node.getByTestId('fw-rule').first()).toBeVisible()
    await expect(node.getByTestId('fw-menu')).toHaveCount(0)
    await expect(node.getByRole('button')).toHaveText([/^Not active only/])
    // phase 3: the cluster's objects have controls; node2 is on nftables, so all are off and named by the row that says so
    await page.goto('/c/acme-lab/network')
    const net = page.getByTestId('network-page')
    await expect(page.getByTestId('fw-blocked')).toContainText('nftables')
    await expect(net.getByTestId('fw-menu').first()).toBeVisible()
    const at = await net.getByRole('button').evaluateAll((all) => all.map((b) => [b.getAttribute('aria-disabled'), b.getAttribute('aria-describedby')]))
    // phase 4: the row Cluster of the level table has a menu; it stays on, because the firewall can always be turned off. Beside it only the filter is on
    const on = net.getByRole('button', { name: /^Not active only/ })
    expect(await on.evaluate((b) => [b.getAttribute('aria-disabled'), b.getAttribute('aria-describedby')])).toEqual([null, null])
    expect(at.filter(([, by]) => by === null)).toEqual([[null, null], [null, null]])
    await net.getByRole('button', { name: 'Cluster: actions', exact: true }).click()
    await expect(page.getByTestId('fw-do-enable')).toHaveText(/^Turn off/)
    await page.keyboard.press('Escape')
    expect(at.length).toBeGreaterThan(10)
    for (const b of at.filter(([, by]) => by !== null)) expect(b).toEqual(['true', 'fw-blocked'])
  })

  test('a list that could not be read cannot be added to', async ({ page }) => {
    await start(page)
    const vm = { ...lab.vms[251], writable: true, write_blocked: null, aliases: null, errors: [{ scope: 'guest.aliases', node: 'node1', vmid: 251, error: 'timeout' }] }
    await page.route('**/vms/node1/251/firewall', (r) => r.fulfill({ json: { data: vm, fetched_at: Date.now() / 1000, stale: false } }))
    await page.reload()
    await expect(page.getByTestId('fw-add-alias')).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-add-ipset')).not.toHaveAttribute('aria-disabled', 'true')
  })
})

// No `times: 1` on these routes: Playwright then stops intercepting while the page reads again, and now and then one of those reads never gets an answer.
const json = (status, body) => (r) => r.fulfill({ status, json: body })
test.describe('it is not known whether a write was saved', () => {
  const cut = async (r) => { await r.fetch(); await r.abort() } // saved, and the connection is lost
  const html = (status) => async (r) => { await r.fetch(); await r.fulfill({ status, contentType: 'text/html', body: '<h1>Gateway</h1>' }) }
  for (const [name, how, why] of [
    ['the connection is lost', cut, 'overvisor-api does not answer'], ['a proxy gives up (504)', html(504), 'What came back is not from overvisor-api (504)'], ['a proxy gives up (502)', html(502), 'not from overvisor-api (502)'],
    ['200 without an answer', async (r) => { await r.fetch(); await r.fulfill({ status: 200, body: '' }) }, 'What came back could not be read'],
    ['a node loses another (596)', async (r) => { await r.fetch(); await json(502, { error: 'pve_refused', upstream_status: 596, detail: 'Connection timed out' })(r) }, 'Proxmox lost the connection on the way (596)'],
  ]) {
    test(`${name}: the dialog says so, has nothing to send with, and stays until it is closed`, async ({ page }) => {
      await start(page)
      await pick(page, 'Rule 0', 'down')
      await ready(page)
      await page.route('**/rules/0/move', how)
      let asked = 0
      page.on('request', (r) => { if (r.url().endsWith('/firewall/check')) asked++ })
      await submit(page).click()
      const box = page.getByTestId('fw-refusal')
      await expect(box.getByTestId('fw-chip')).toHaveAttribute('data-tone', 'unknown')
      await expect(box).toBeFocused()
      await expect(page.getByTestId('fw-refusal-why')).toContainText(why)
      await expect(page.getByTestId('fw-refusal-why')).toContainText('Whether the change was saved is not known.')
      await expect(submit(page)).toHaveCount(0)
      await expect(page.getByTestId('fw-check-again')).toHaveCount(0)
      await expect(page.getByTestId('fw-changed')).toHaveCount(0)
      await expect(page.getByTestId('fw-f-to')).toBeDisabled()
      await expect(page.getByTestId('fw-facts').getByRole('columnheader')).toHaveText(['Value', 'Before', 'Sent'])
      await expect(fact(page, 'to')).toHaveText('Position01')
      // the page behind it has the new state by now, and somebody else changes it once more: the dialog says the same
      await expect(page.locator('[data-testid=fw-rule][data-pos="1"]')).toContainText('webservers')
      await hook(page, 'vmid=251&elsewhere=insert')
      await page.keyboard.press('Enter')
      await page.waitForTimeout(600)
      await expect(box).toBeVisible()
      expect(asked).toBe(0)
      expect(await writes(page)).toHaveLength(1)
      await page.getByRole('button', { name: 'Close', exact: true }).click()
      await expect(dialog(page)).toHaveCount(0)
    })
  }

  test('the dialog was closed while it saved: a message says that it is not known', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    await ready(page)
    await page.route('**/firewall/rules/1', async (r) => { await r.fetch(); await new Promise((ok) => setTimeout(ok, 500)); await r.abort() })
    await submit(page).click()
    await page.keyboard.press('Escape')
    await expect(dialog(page)).toHaveCount(0)
    await expect(page.getByText('Not known whether it was saved: Delete rule 1, web1')).toBeVisible()
  })

  test('the guest is moved to another node meanwhile: the message stays, and the change is not offered again', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await pick(page, 'Rule 0', 'down')
    await page.clock.runFor(1000)
    await ready(page)
    await page.route('**/rules/0/move', cut)
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    const there = (rows) => rows.map((r) => (r.vmid === 251 ? { ...r, node: 'node3' } : r))
    await page.route((u) => u.pathname.endsWith('/cluster/resources'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: there(b.data) } }) })
    await page.route((u) => u.pathname.endsWith('/live'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: { ...b.data, cluster_resources: there(b.data.cluster_resources) } } }) })
    await page.route('**/vms/node3/251/firewall', async (r) => r.fulfill({ response: await r.fetch({ url: r.request().url().replace('node3', 'node1') }) }))
    await page.clock.runFor(65_000)
    await expect(page.getByTestId('fw-guest-status')).toContainText('node3')
    await expect(page.getByText('Not known whether it was saved: Move rule 0, web1')).toBeVisible()
    await expect(dialog(page)).toHaveCount(0)
    expect(await writes(page)).toHaveLength(1)
  })
})

// `readsFail`: the page cannot read the guest's firewall while it is on.
test.describe('after an unknown outcome nothing makes the same change a second time', () => {
  const GUEST = '**/vms/node1/251/firewall'
  const titles = { options: 'Edit options', 'rule_move up': 'Move rule 1' }
  const controls = (page) => page.getByTestId('vm-firewall').getByRole('button').filter({ hasNotText: 'Not active only' })
  const allOff = async (page) => {
    expect(await controls(page).count()).toBeGreaterThan(8)
    for (const b of await controls(page).all()) {
      await expect(b).toHaveAttribute('aria-disabled', 'true')
      await expect(b).toHaveAttribute('aria-describedby', 'fw-blocked')
      // a forced click does not wait for the page to lie still: on a busy host the button can move out of view under it, so it is tried again until it lands
      await expect(() => b.click({ force: true, timeout: 1000 })).toPass({ timeout: 10_000 })
      for (const k of ['Enter', 'Space', 'ArrowDown']) await page.keyboard.press(k)
    }
    await expect(page.locator('dialog[open], [role=menu]')).toHaveCount(0)
  }

  for (const [label, open, fill, method] of OPS) {
    test(`${label}: saved, the answer lost, the page cannot read again: the tab says so and every control is off until it has read`, async ({ page }) => {
      await page.clock.install()
      await start(page)
      await open(page)
      await fill?.(page)
      await page.clock.runFor(1000)
      await ready(page)
      await page.route(GUEST, json(503, { error: 'cluster_unreachable' }))
      await page.route((u) => /\/vms\/node1\/251\/firewall\/(?!check|choices)/.test(u.pathname), async (r) => { await r.fetch(); await r.abort() })
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
      await page.getByTestId('fw-cancel').click()
      await expect(dialog(page)).toHaveCount(0)
      const row = page.getByTestId('fw-blocked')
      await expect(row).toContainText('Not known whether it was saved: ')
      if (titles[label]) await expect(row).toContainText(`Not known whether it was saved: ${titles[label]}, web1. The firewall was not read again after that.`)
      await expect(row).toContainText('Fix: Reload the page.')
      await allOff(page)
      // the page tries by itself, and fails: nothing changes
      await page.clock.runFor(31_000)
      await expect(row).toBeVisible()
      await page.unroute(GUEST)
      await page.clock.runFor(61_000)
      await expect(row).toHaveCount(0)
      await expect(page.getByTestId('fw-add-rule')).not.toHaveAttribute('aria-disabled', 'true')
      const sent = await writes(page)
      expect(sent.map((w) => w.method)).toEqual([method])
    })
  }

  test('an old state is not a new one: neither the API\'s copy from before nor what it gives while Proxmox does not answer', async ({ page }) => {
    await page.clock.install()
    await start(page)
    const old = await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()
    await page.route(GUEST, (r) => r.fulfill({ json: old }))
    await page.clock.runFor(31_000) // what the page shows is this copy
    await pick(page, 'Rule 0', 'down')
    await page.clock.runFor(1000)
    await ready(page)
    await page.route('**/rules/0/move', async (r) => { await r.fetch(); await r.abort() })
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await page.getByTestId('fw-cancel').click()
    await page.clock.runFor(1000)
    await expect(page.getByTestId('fw-blocked')).toContainText('was not read again after that')
    await page.unroute(GUEST)
    await page.route(GUEST, async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, stale: true } }) })
    await page.clock.runFor(31_000)
    await expect(page.getByTestId('fw-stale')).toBeVisible()
    await expect(page.getByTestId('fw-blocked')).toBeVisible()
    await page.unroute(GUEST)
    await page.clock.runFor(31_000)
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    await expect(page.locator('[data-testid=fw-rule][data-pos="1"]')).toContainText('webservers')
  })

  test('"Reload the page" is a way out: what it then shows was read afterwards', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    await page.route(GUEST, (r) => r.abort())
    await hook(page, 'fail=silent')
    await submit(page).click()
    await page.getByTestId('fw-cancel').click()
    await expect(page.getByTestId('fw-blocked')).toContainText('Reload the page.')
    await page.unroute(GUEST)
    await page.reload()
    await expect(page.locator('[data-testid=fw-rule][data-pos="1"]')).toContainText('webservers')
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
  })

  /** Fills in a new rule, and sends it; the answer comes when `answer()` is called. */
  async function slowRule(page) {
    let answer
    const wait = new Promise((ok) => { answer = ok })
    await page.route('**/firewall/rules', async (r) => { await r.fetch(); await wait; await r.abort() })
    const fill = async () => { await page.getByTestId('fw-add-rule').click(); await page.getByTestId('fw-f-comment').fill('Once') }
    await fill()
    await ready(page)
    await submit(page).click()
    await expect(submit(page)).toHaveText('Saving…')
    await page.keyboard.press('Escape')
    await expect(dialog(page)).toHaveCount(0)
    return { answer, fill }
  }

  test('a new rule, closed while it saves and filled in again: it cannot be sent before the outcome, nor in that dialog afterwards', async ({ page }) => {
    await start(page)
    const { answer, fill } = await slowRule(page)
    await fill()
    await expect(submit(page)).toHaveAccessibleDescription('Another change of this guest is being saved.')
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-comment').press('Enter')
    answer()
    await expect(page.getByTestId('fw-refusal-why')).toHaveText('Not known whether it was saved: Add rule, web1.')
    await expect(page.getByTestId('fw-refusal-fix')).toHaveText('Close this and look at the current values.')
    // the page has read again: its controls are on, but this dialog was opened on what was there before
    await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
    await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
    await page.waitForTimeout(1000)
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-comment').press('Enter')
    await expect(page.getByTestId('fw-check-again')).toHaveCount(0)
    expect(await writes(page)).toHaveLength(1)
    await page.getByTestId('fw-cancel').click()
    await pick(page, 'Rule 0', 'edit')
    await expect(page.getByTestId('fw-f-comment')).toHaveValue('Once')
    await page.getByTestId('fw-f-comment').fill('Twice')
    await ready(page)
  })

  test('the tab is left while it saves, and opened again before the answer: the same', async ({ page }) => {
    await start(page)
    const { answer, fill } = await slowRule(page)
    await page.getByTestId('fw-nics-hardware').click()
    await expect(page.getByTestId('vm-firewall')).toHaveCount(0)
    await page.goBack()
    await expect(page.getByTestId('vm-firewall')).toBeVisible()
    await fill()
    await expect(submit(page)).toHaveAccessibleDescription('Another change of this guest is being saved.')
    answer()
    await expect(page.getByTestId('fw-refusal-fix')).toHaveText('Close this and look at the current values.')
    await submit(page).click({ force: true })
    await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
    expect(await writes(page)).toHaveLength(1)
  })

  test('another change that was saved in the meantime does not close a dialog: it goes on with the current values', async ({ page }) => {
    await start(page)
    let answer
    const wait = new Promise((ok) => { answer = ok })
    await page.route('**/rules/0/move', async (r) => { const a = await r.fetch(); await wait; await r.fulfill({ response: a }) })
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    await submit(page).click()
    await page.keyboard.press('Escape')
    await page.getByTestId('fw-add-alias').click()
    await page.getByTestId('fw-f-name').fill('cache')
    await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
    await expect(submit(page)).toHaveAccessibleDescription('Another change of this guest is being saved.')
    answer()
    await ready(page)
    await saved(page)
    expect((await writes(page)).map((w) => w.method)).toEqual(['POST', 'POST'])
  })

  for (const [name, more, why] of [['no answer', 'fail=silent', 'no answer came back'], ...[502, 503, 504, 595, 596, 599].map((s) => [`Proxmox answered ${s}`, `fail=lost-${s}`, `Proxmox answered ${s}`])]) {
    test(`the API says that the outcome is not known, ${name}: the dialog freezes, and the change is there once`, async ({ page }) => {
      await start(page)
      await pick(page, 'Rule 0', 'down')
      await ready(page)
      await hook(page, more)
      await submit(page).click()
      await expect(page.getByTestId('fw-refusal-why')).toContainText(`${why}. It was not sent again. Whether the change was saved is not known.`)
      await expect(page.getByTestId('fw-refusal')).toBeFocused()
      await expect(submit(page)).toHaveCount(0)
      await page.keyboard.press('Enter')
      await expect(page.locator('[data-testid=fw-rule][data-pos="1"]')).toContainText('webservers')
      expect(await writes(page)).toHaveLength(1)
    })
  }

  test('"Move up" after the rule is there: nothing to change, by button and by Enter', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=insert'] })
    await pick(page, 'Rule 2', 'up')
    await ready(page)
    let n = 0
    await page.route('**/rules/*/move', async (r) => { if (n++) return r.continue(); await r.fetch(); return json(409, { error: 'changed', detail: 'Nothing was saved' })(r) })
    await submit(page).click()
    await expect(submit(page)).toHaveAccessibleDescription('Nothing to change: the rule is at position 1 already.')
    await expect(dialog(page)).toContainText('Move rule 1: web1')
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-to').press('Enter')
    expect(await writes(page)).toHaveLength(1)
  })
})

test('while a write is under way no field takes anything, and the keyboard keeps its place; what it was refused with stays until the next press', async ({ page }) => {
  await start(page)
  await pick(page, 'Rule 1', 'edit')
  const field = (k) => page.getByTestId(`fw-f-${k}`)
  await field('source').selectOption({ label: 'Address or network' })
  await field('source-text').fill('10.20.0.9')
  await field('comment').fill('One')
  await ready(page)
  let answer
  const wait = new Promise((ok) => { answer = ok })
  await page.route('**/firewall/rules/1', async (r) => { await wait; await json(502, { error: 'pve_refused', upstream_status: 500, detail: 'disk full' })(r) })
  await field('comment').press('Enter')
  await expect(submit(page)).toHaveText('Saving…')
  await expect(field('comment')).toBeFocused()
  await page.keyboard.type(' more')
  await field('source-text').focus()
  await page.keyboard.type('9')
  for (const [k, keys] of [['action', 'D'], ['log', 'info'], ['source', 'Any'], ['enable', ' ']]) {
    await expect(field(k)).toHaveAttribute('aria-disabled', 'true')
    await field(k).focus()
    await page.keyboard.type(keys)
    await expect(field(k)).toBeFocused()
  }
  await noAxe(page)
  answer()
  await expect(page.getByTestId('fw-refusal')).toContainText('disk full')
  await expect(field('comment')).toHaveValue('One')
  await expect(field('source-text')).toHaveValue('10.20.0.9')
  await expect(field('action')).toHaveValue('ACCEPT')
  await expect(field('log')).toHaveValue('')
  await expect(field('enable')).toBeChecked()
  await expect(field('action')).not.toHaveAttribute('aria-disabled')
  // the next request has passed its check: the refusal of the last one is still there, until the button is pressed
  await field('comment').fill('Two')
  await ready(page)
  await expect(page.getByTestId('fw-refusal')).toContainText('disk full')
  await page.unroute('**/firewall/rules/1')
  await saved(page)
  expect((await writes(page)).map((w) => w.body.rule.comment)).toEqual(['Two'])
})

test('the page reads something new during a write that is refused: the refusal is said', async ({ page }) => {
  await page.clock.install()
  await start(page)
  await pick(page, 'Rule 1', 'edit')
  await page.getByTestId('fw-f-comment').fill('One')
  await page.clock.runFor(1000)
  await ready(page)
  let answer
  const wait = new Promise((ok) => { answer = ok })
  await page.route('**/firewall/rules/1', async (r) => { await wait; await json(502, { error: 'pve_refused', upstream_status: 500, detail: 'disk full' })(r) })
  await submit(page).click()
  await hook(page, 'vmid=251&elsewhere=insert')
  await page.clock.runFor(31_000)
  await expect(dialog(page)).toContainText('Edit rule 2: web1')
  answer()
  await expect(page.getByTestId('fw-refusal')).toContainText('disk full')
  await page.clock.runFor(1000)
  await ready(page)
  await expect(page.getByTestId('fw-refusal')).toContainText('disk full')
})

test('the words at the button: "Delete" stays when its rule is gone, and without a marked field the refusal is named', async ({ page }) => {
  await start(page)
  await pick(page, 'Rule 1', 'delete')
  await ready(page)
  const red = await submit(page).evaluate((e) => getComputedStyle(e).backgroundColor)
  await hook(page, 'vmid=251&elsewhere=delete&pos=1')
  await submit(page).click()
  await expect(page.getByTestId('fw-gone')).toBeVisible()
  await expect(submit(page)).toHaveText('Delete')
  await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
  await expect.poll(() => submit(page).evaluate((e) => getComputedStyle(e).backgroundColor)).toBe(red)
  await page.getByTestId('fw-cancel').click()
  await hook(page, 'vmid=251&elsewhere=icmp&pos=0')
  await page.reload()
  await pick(page, 'Rule 0', 'edit')
  await page.getByTestId('fw-f-macro').selectOption('SSH')
  await expect(page.getByTestId('fw-refusal-why')).toContainText('Protocol: ')
  await expect(page.getByTestId('fw-field-error')).toHaveCount(0)
  await expect(submit(page)).toHaveAccessibleDescription('Refused: see the reason above.')
})

test.describe('what closes the guest', () => {
  const closed = (page) => fact(page, 'closed')
  for (const width of [320, 1440]) test(`a new rule that drops everything asks for the guest's name and names the rule, ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 })
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-action').selectOption('DROP')
    await expect(closed(page)).toContainText('Closed by rule 0 of the list after the change')
    await expect(closed(page)).toContainText('Policy in DROP, 0 ACCEPT rules that open')
    await expect(submit(page)).toHaveAccessibleDescription('Type web1 above to confirm.')
    await submit(page).click({ force: true })
    await expect(page.getByTestId('fw-confirm')).toBeFocused()
    await expect(page.getByTestId('fw-confirm')).toBeInViewport()
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await saved(page)
    expect((await writes(page))[0].body).toMatchObject({ confirm: 'web1', rule: { action: 'DROP' } })
  })

  test('a DROP from every address is one without a condition; one from a network is not', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-action').selectOption('DROP')
    await page.getByTestId('fw-f-source').selectOption({ label: 'Address or network' })
    for (const [source, closes] of [['0.0.0.0/0', true], ['10.20.3.0/24', false], ['::/0', true]]) {
      await page.getByTestId('fw-f-source-text').fill(source)
      if (closes) await expect(page.getByTestId('fw-closed-by')).toHaveText('Closed by rule 0 of the list after the change')
      else { await expect(closed(page)).toHaveCount(0); await ready(page) }
      await expect(page.getByTestId('fw-confirm')).toHaveCount(closes ? 1 : 0)
    }
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await saved(page)
    expect((await writes(page))[0].body).toMatchObject({ confirm: 'web1', rule: { action: 'DROP', source: '::/0' } })
  })

  test('a DROP on the only NIC, or from addresses that together are every address, is one without a condition; with one address left out it is not', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-action').selectOption('DROP')
    await page.getByTestId('fw-f-iface').selectOption('net0')
    const expected = async (closes) => {
      if (closes) await expect(page.getByTestId('fw-closed-by')).toHaveText('Closed by rule 0 of the list after the change')
      else { await expect(closed(page)).toHaveCount(0); await ready(page) }
      await expect(page.getByTestId('fw-confirm')).toHaveCount(closes ? 1 : 0)
    }
    await expected(true)
    await page.getByTestId('fw-f-source').selectOption({ label: 'Address or network' })
    for (const [source, closes] of [['0.0.0.0/1', false], ['0.0.0.0/1,128.0.0.0/1', true], ['0.0.0.1-255.255.255.255', false], ['0.0.0.0-255.255.255.255', true], ['::/1', false], ['8000::/1,::/1', true]]) {
      await page.getByTestId('fw-f-source-text').fill(source)
      await expected(closes)
    }
    await submit(page).click({ force: true })
    expect(await writes(page)).toEqual([])
    await page.getByTestId('fw-confirm').fill('web1')
    await saved(page)
    expect((await writes(page))[0].body).toMatchObject({ confirm: 'web1', rule: { action: 'DROP', iface: 'net0' } })
  })

  test('a move that puts such a rule first', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=closed-above'] })
    await pick(page, 'Rule 1', 'up')
    await expect(page.getByTestId('fw-closed-by')).toHaveText('Closed by rule 0 of the list after the change')
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await saved(page)
    expect((await writes(page))[0].body).toMatchObject({ to: 0, confirm: 'web1' })
  })

  test('a rule in a security group, and no such line when only the policy closes the guest', async ({ page }) => {
    await start(page)
    const inbound_after = { policy_in: 'ACCEPT', accept_rules: [], closed_by: { pos: 2, group: 'webservers' }, filters_now: true, why: [] }
    await page.route('**/firewall/check', json(200, { ok: true, confirm_needed: true, inbound_after }))
    await pick(page, 'Rule 1', 'delete')
    await expect(page.getByTestId('fw-closed-by')).toHaveText('Closed by rule 2 (security group webservers) of the list after the change')
    await page.getByTestId('fw-cancel').click()
    await page.unroute('**/firewall/check')
    await hook(page, 'vmid=251&elsewhere=one-rule')
    await page.reload()
    await pick(page, 'Rule 0', 'delete')
    await expect(closed(page)).toBeVisible()
    await expect(page.getByTestId('fw-closed-by')).toHaveCount(0)
  })
})

test('an IP set that Proxmox reads as a filter: a label, and only its comment can be changed', async ({ page }) => {
  await start(page)
  await expect(page.getByTestId('fw-reserved')).toHaveText(['Reserved by Proxmox: it limits the addresses net0 may send from'])
  const off = async (menu, actions) => {
    await page.getByRole('button', { name: `${menu}: actions` }).click()
    for (const a of actions) {
      await expect(page.getByTestId(`fw-do-${a}`)).toHaveAttribute('aria-disabled', 'true')
      await expect(page.getByTestId(`fw-do-${a}`)).toContainText('Reserved by Proxmox')
    }
    await page.keyboard.press('Escape')
  }
  await off('IP set ipfilter-net0', ['add-entry', 'delete'])
  await off('Entry 10.20.0.81 of ipfilter-net0', ['edit', 'delete'])
  await pick(page, 'IP set ipfilter-net0', 'edit')
  await expect(page.getByTestId('fw-f-name')).toHaveCount(0)
  await page.getByTestId('fw-f-comment').fill('Mine')
  await ready(page)
  await saved(page)
  expect((await writes(page))[0]).toMatchObject({ path: '/vms/node1/251/firewall/ipsets/ipfilter-net0', body: { comment: 'Mine' } })
  // somebody types such a name: the API's sentence stands at the field
  await page.getByTestId('fw-add-ipset').click()
  await page.getByTestId('fw-f-name').fill('ipfilter-net1')
  await expect(page.getByTestId('fw-f-name')).toHaveAccessibleDescription('reserved by Proxmox: it limits the addresses net1 may send from; change it in Proxmox')
})

test('an alias that such an IP set names: a label, and only its comment can be changed', async ({ page }) => {
  await start(page, { more: ['vmid=251&elsewhere=filter-spare'] })
  const alias = (name) => page.getByTestId('fw-aliases').getByRole('row').filter({ has: page.getByRole('button', { name: `Alias ${name}: actions` }) })
  await expect(alias('spare').getByTestId('fw-reserved')).toHaveText('Reserved by Proxmox: ipfilter-net0 names it')
  await expect(alias('balancer').getByTestId('fw-reserved')).toHaveCount(0)
  const remove = page.getByTestId('fw-do-delete')
  await page.getByRole('button', { name: 'Alias spare: actions' }).click()
  await expect(remove).toHaveAttribute('aria-disabled', 'true')
  await expect(remove).toContainText('Reserved by Proxmox')
  await remove.click({ force: true })
  await expect(dialog(page)).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Alias balancer: actions' }).click()
  await expect(remove).not.toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await noAxe(page)
  await pick(page, 'Alias spare', 'edit')
  await expect(page.getByTestId('fw-f-name')).toHaveCount(0)
  await expect(page.getByTestId('fw-f-cidr')).toHaveCount(0)
  await page.getByTestId('fw-f-comment').fill('Mine')
  await ready(page)
  await saved(page)
  const [w, ...rest] = await writes(page)
  expect(rest).toEqual([])
  expect(w).toMatchObject({ method: 'PUT', path: '/vms/node1/251/firewall/aliases/spare' })
  expect(w.body).toEqual({ digest: expect.any(String), cidr: '10.20.0.81', comment: 'Mine' })
})

test('an alias becomes one while its dialog is open, and a name that such an IP set uses: the API\'s sentence stands at the field', async ({ page }) => {
  const text = 'reserved by Proxmox: ipfilter-net0 names this alias and limits the addresses net0 may send from; change it in Proxmox'
  await start(page)
  await pick(page, 'Alias spare', 'edit')
  await page.getByTestId('fw-f-cidr').fill('10.20.0.82')
  await ready(page)
  await hook(page, 'vmid=251&elsewhere=filter-spare')
  await submit(page).click()
  await expect(page.getByTestId('fw-f-cidr')).toHaveAccessibleDescription(text)
  await page.getByTestId('fw-cancel').click()
  await hook(page, 'vmid=251&elsewhere=filter-office')
  await page.reload()
  await page.getByTestId('fw-add-alias').click()
  await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
  await page.getByTestId('fw-f-name').fill('office')
  await expect(page.getByTestId('fw-f-name')).toHaveAccessibleDescription(text)
  await page.getByTestId('fw-cancel').click()
  await pick(page, 'Alias balancer', 'edit')
  await page.getByTestId('fw-f-name').fill('office')
  await expect(page.getByTestId('fw-f-name')).toHaveAccessibleDescription(text)
  expect(await writes(page)).toEqual([])
})

test('a new entry stands where Proxmox sorts it, and an IPv6 alias says so', async ({ page }) => {
  await start(page)
  await pick(page, 'IP set members', 'add-entry')
  await page.getByTestId('fw-f-cidr-text').fill('10.20.0.77')
  await ready(page)
  await saved(page)
  await expect(page.locator('[data-set=members]').filter({ hasText: '10.20.0.77' })).toHaveCount(1)
  const entries = (await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()).data.ipsets.find((s) => s.name === 'members').entries
  expect(entries.map((e) => e.cidr)).toEqual(['10.20.0.68', '10.20.0.77', '10.20.1.0/24', '2001:db8::68'])
  await page.getByTestId('fw-add-alias').click()
  await page.getByTestId('fw-f-name').fill('six')
  await page.getByTestId('fw-f-cidr').fill('2001:db8::/64')
  await ready(page)
  await saved(page)
  await expect(page.getByTestId('fw-aliases').getByRole('row').filter({ hasText: 'six' })).toContainText('IPv6')
})

test('the IP filter is in the table of options and not in the dialog; a default that is not known is a value like the others', async ({ page }) => {
  await start(page)
  const option = (name) => page.getByTestId('fw-options').getByRole('row').filter({ has: page.getByRole('rowheader', { name, exact: true }) })
  await expect(option('IP filter').getByRole('cell')).toHaveText(['On', 'Set in Proxmox'])
  await expect(option('Allow DHCP').getByRole('cell')).toHaveText(['Default (not known)', 'Proxmox\'s default'])
  await page.getByTestId('fw-edit-options').click()
  await expect(page.getByTestId('fw-opt-dhcp')).toBeVisible()
  await expect(page.getByTestId('fw-opt-ipfilter')).toHaveCount(0)
})

test('the security groups are a row: a link to the Network page, one that is not there, and a list that was not read', async ({ page }) => {
  await start(page)
  const row = page.getByTestId('fw-groups-named')
  await expect(page.getByTestId('fw-guest-rules')).not.toContainText('Security groups named here')
  await expect(page.getByTestId('fw-nics')).not.toContainText('can apply here')
  const vm = (more) => ({ ...lab.vms[251], writable: true, write_blocked: null, ...more })
  const serve = async (data) => {
    await page.unroute('**/vms/node1/251/firewall')
    await page.route('**/vms/node1/251/firewall', json(200, { data, fetched_at: Date.now() / 1000, stale: false }))
    await page.reload()
  }
  const [rule] = lab.vms[251].rules
  await serve(vm({ groups: ['old', 'webservers'], rules: [rule, { ...rule, pos: 1, action: 'old', active: false, why: ['group_missing'] }] }))
  await expect(row.locator('[data-group=old]')).toHaveText('old Not configured')
  await expect(row.getByRole('link')).toHaveText(['webservers'])
  await serve(vm({ errors: [{ scope: 'cluster.groups', node: null, vmid: null, error: 'timeout' }] }))
  await expect(row).toHaveText('webservers Unknown')
  await expect(row.getByRole('link')).toHaveCount(0)
  await page.unroute('**/vms/node1/251/firewall')
  await page.reload()
  await row.getByRole('link', { name: 'webservers' }).click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/network$/)
})

test.describe('after 409 changed', () => {
  const reads = (page) => { const n = { all: 0 }; page.on('request', (r) => { if (r.url().endsWith('/vms/node1/251/firewall') && r.method() === 'GET') n.all++ }); return n }
  test('the API still had an old copy: one read gives the new values', async ({ page }) => {
    await start(page)
    await hook(page, 'vmid=251&elsewhere=options&copy=old')
    await page.reload() // what the page shows is the copy
    await page.getByTestId('fw-edit-options').click()
    const n = reads(page)
    await page.getByTestId('fw-opt-dhcp').selectOption('on')
    await expect(page.getByTestId('fw-changed')).toContainText('The values below are the current ones')
    await expect(page.getByTestId('fw-opt-policy_out')).toHaveValue('REJECT')
    await ready(page)
    expect(n.all).toBe(1)
  })

  test('the new state cannot be read: the dialog says so, the button stays off, and Check again tries once more', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-dhcp').selectOption('on')
    await page.clock.runFor(1000)
    await ready(page)
    await page.route('**/vms/node1/251/firewall', json(503, { error: 'cluster_unreachable' }))
    await hook(page, 'vmid=251&elsewhere=options')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toContainText('It is being read again.')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await expect(page.getByTestId('fw-check-again')).toHaveCount(0)
    await page.clock.runFor(6000)
    await expect(page.getByTestId('fw-changed')).toContainText('It could not be read again.')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    await page.unroute('**/vms/node1/251/firewall')
    await page.getByTestId('fw-check-again').click()
    await page.clock.runFor(1000)
    await expect(page.getByTestId('fw-opt-policy_out')).toHaveValue('REJECT')
    await page.clock.runFor(1000)
    await ready(page)
    expect(await writes(page)).toEqual([])
    await saved(page)
    expect(await writes(page)).toHaveLength(1)
  })

  test('one of two equal rules is gone: nothing can be sent', async ({ page }) => {
    await start(page, { more: ['vmid=251&elsewhere=twins'] })
    await pick(page, 'Rule 0', 'delete')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=delete&pos=0')
    await submit(page).click()
    await expect(page.getByTestId('fw-gone')).toContainText('changed or deleted in the meantime')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect(await writes(page)).toEqual([])
  })
})

test('the guest becomes read only while a dialog is open, and can be changed again: the dialog says why, and its button comes back', async ({ page }) => {
  await page.clock.install()
  await start(page)
  await pick(page, 'Rule 1', 'delete')
  await page.clock.runFor(1000)
  await ready(page)
  await hook(page, 'cluster=offline')
  await page.clock.runFor(31_000)
  await refused(page, 'Read only', 'Offline: node3.', 'Bring every node back online')
  await expect(submit(page)).toHaveAccessibleDescription('Read only: see the reason above.')
  await hook(page, 'cluster=none')
  await page.clock.runFor(31_000)
  await ready(page)
  await expect(page.getByTestId('fw-refusal')).toHaveCount(0)
})

test('the keyboard keeps its place when the row is gone: an entry deleted, an alias with a new name', async ({ page }) => {
  await start(page)
  await pick(page, 'Entry 10.20.0.68 of members', 'delete')
  await ready(page)
  await submit(page).focus()
  await page.keyboard.press('Enter')
  await expect(dialog(page)).toHaveCount(0)
  await expect(page.getByTestId('fw-add-ipset')).toBeFocused()
  await pick(page, 'Alias spare', 'edit')
  await page.getByTestId('fw-f-name').fill('front')
  await ready(page)
  await page.keyboard.press('Enter')
  await expect(dialog(page)).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Alias front: actions' })).toBeVisible()
  await expect(page.getByTestId('fw-add-alias')).toBeFocused()
})

test('a comment of 200 characters outside the basic plane goes through; one that is too long is said at the field', async ({ page }) => {
  await start(page)
  await pick(page, 'Rule 1', 'edit')
  await page.getByTestId('fw-f-comment').fill('\u{1F600}'.repeat(200))
  await ready(page)
  await page.getByTestId('fw-f-comment').fill('a'.repeat(257))
  await expect(page.getByTestId('fw-f-comment')).toHaveAccessibleDescription('at most 256 characters')
})

test('320 px: no word in the first column of a refusal is broken', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 844 })
  await start(page, { more: ['vmid=251&case=locked'] })
  await pick(page, 'Rule 1', 'delete')
  const heads = page.getByTestId('fw-refusal').getByRole('rowheader')
  await expect(heads).toHaveCount(3)
  const lines = await heads.evaluateAll((all) => all.map((th) => { const r = document.createRange(); r.selectNodeContents(th); return new Set([...r.getClientRects()].map((x) => Math.round(x.top))).size }))
  expect(lines).toEqual([1, 1, 1])
})

test('NICs: the way to the Hardware tab, and "No NIC has the firewall flag" when that is so', async ({ page }) => {
  await start(page)
  await expect(page.getByTestId('vm-firewall')).not.toContainText('No NIC has the firewall flag')
  await page.goto('/c/acme-lab/guests/205/firewall')
  await expect(page.getByTestId('vm-firewall')).toContainText('No NIC has the firewall flag')
  await page.getByTestId('fw-nics-hardware').click()
  await expect(page).toHaveURL(/\/guests\/205\/hardware$/)
})

test('a container has the same controls, and no link to a Hardware tab it does not have', async ({ page }) => {
  await start(page)
  const lxc = (rows) => rows.map((r) => (r.vmid === 251 ? { ...r, type: 'lxc', id: 'lxc/251' } : r))
  await page.route((u) => u.pathname.endsWith('/cluster/resources'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: lxc(b.data) } }) })
  await page.route((u) => u.pathname.endsWith('/live'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: { ...b.data, cluster_resources: lxc(b.data.cluster_resources) } } }) })
  await page.goto(TAB)
  await expect(page.getByTestId('fw-guest-status')).toBeVisible()
  await expect(page.getByTestId('fw-nics-hardware')).toHaveCount(0)
  await pick(page, 'Rule 1', 'delete')
  await ready(page)
  await saved(page)
  expect(await writes(page)).toHaveLength(1)
})

test('what a rule may name could not be read: the dialog says so, and an address can be typed', async ({ page }) => {
  await start(page)
  await page.route('**/firewall/choices', (r) => r.fulfill({ status: 502, json: { error: 'pve_error', upstream_status: 500 } }))
  await page.getByTestId('fw-add-rule').click()
  await expect(page.getByTestId('fw-choices-unread')).toHaveCount(2)
  await page.getByTestId('fw-f-source').selectOption({ label: 'Address or network' })
  await page.getByTestId('fw-f-source-text').fill('10.20.0.0/24')
  await ready(page)
})

test('with the keyboard alone: open, choose, type, save, and the focus comes back', async ({ page }) => {
  await start(page)
  const menu = page.getByRole('button', { name: 'Rule 1: actions' })
  await menu.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-do-edit')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-f-type')).toBeFocused()
  const tabTo = async (id) => { for (let i = 0; i < 25; i++) { if (await page.getByTestId(id).evaluate((e) => e === document.activeElement)) return; await page.keyboard.press('Tab') } throw new Error(`no way to ${id}`) }
  await tabTo('fw-f-comment')
  await page.keyboard.type('Monitoring')
  await ready(page)
  await tabTo('fw-submit')
  await page.keyboard.press('Enter')
  await expect(dialog(page)).toHaveCount(0)
  await expect(menu).toBeFocused()
  expect(await writes(page)).toHaveLength(1)
  // Escape closes, and nothing is sent; Enter in a field sends what the button would
  await page.getByTestId('fw-add-alias').focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-f-name')).toBeFocused()
  await page.keyboard.type('cache')
  await page.keyboard.press('Escape')
  await expect(dialog(page)).toHaveCount(0)
  await expect(page.getByTestId('fw-add-alias')).toBeFocused()
  // a deletion starts on Cancel, never on the button that deletes
  await page.getByRole('button', { name: 'Rule 0: actions' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-do-edit')).toBeFocused()
  await page.keyboard.press('End')
  await expect(page.getByTestId('fw-do-delete')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('fw-cancel')).toBeFocused()
  expect(await writes(page)).toHaveLength(1)
})

const LOOKS = [
  ['options', (p) => p.getByTestId('fw-edit-options').click()], ['add rule', async (p) => { await p.getByTestId('fw-add-rule').click(); await p.getByTestId('fw-f-proto').selectOption('tcp'); await p.getByTestId('fw-f-source').selectOption({ label: 'Address or network' }) }],
  ['edit rule', (p) => pick(p, 'Rule 1', 'edit')], ['move', (p) => pick(p, 'Rule 0', 'down')], ['toggle', (p) => pick(p, 'Rule 0', 'toggle')], ['delete rule', (p) => pick(p, 'Rule 1', 'delete')],
  ['add alias', (p) => p.getByTestId('fw-add-alias').click()], ['edit alias', (p) => pick(p, 'Alias spare', 'edit')], ['delete alias', (p) => pick(p, 'Alias spare', 'delete')],
  ['add set', (p) => p.getByTestId('fw-add-ipset').click()], ['edit set', (p) => pick(p, 'IP set zspare', 'edit')], ['delete set', (p) => pick(p, 'IP set zspare', 'delete')],
  ['add entry', (p) => pick(p, 'IP set members', 'add-entry')], ['edit entry', (p) => pick(p, 'Entry 10.20.0.68 of members', 'edit')], ['delete entry', (p) => pick(p, 'Entry 10.20.0.68 of members', 'delete')],
]
for (const theme of ['light', 'dark']) {
  for (const [part, looks] of [['options and rules', LOOKS.slice(0, 6)], ['aliases', LOOKS.slice(6, 9)], ['IP sets', LOOKS.slice(9)], ['a refusal and the name', []]]) test(`every dialog is accessible and fits from 320 to 1440 px, ${part}: ${theme}`, async ({ page }) => {
    test.setTimeout(120_000)
    await setTheme(page, theme)
    await start(page)
    await noAxe(page)
    const fits = async (name) => {
      for (const width of [320, 390, 768, 1024, 1440]) {
        await page.setViewportSize({ width, height: 900 })
        await expect.poll(() => page.evaluate(() => {
          const d = document.querySelector('dialog[open]')
          const box = d.getBoundingClientRect()
          const wide = [d, ...d.querySelectorAll('*')].filter((e) => !['INPUT', 'SELECT', 'OPTION'].includes(e.tagName) && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== 'inline' && !e.closest('.sr-only') && e.clientWidth)
          return [box.left < 0 || box.right > innerWidth, document.documentElement.scrollWidth > innerWidth, wide.map((e) => `${e.tagName}.${e.className}`)]
        }), { message: `${name} ${width}` }).toEqual([false, false, []])
      }
    }
    for (const [name, open] of looks) {
      await open(page)
      await expect(dialog(page)).toBeVisible()
      await expect(dialog(page).getByText('Checking…')).toHaveCount(0)
      await noAxe(page)
      await fits(name)
      await page.getByTestId('fw-cancel').click()
      await expect(dialog(page)).toHaveCount(0)
    }
    if (looks.length) return
    await hook(page, 'vmid=251&case=agent')
    await page.getByTestId('fw-add-alias').click()
    await page.getByTestId('fw-f-name').fill('cache')
    await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await noAxe(page)
    await fits('refusal')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&case=none&elsewhere=one-rule')
    await page.reload()
    await pick(page, 'Rule 0', 'delete')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
    await noAxe(page)
    await fits('typed name')
  })

  test(`screenshots of the dialogs ${theme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    await setTheme(page, theme)
    await start(page)
    const shot = async (name, full = false) => { await page.mouse.move(0, 0); await page.screenshot({ path: `docs/screenshots/firewall-${name}-${theme}.png`, fullPage: full }) }
    await shot('guest-edit', true)
    const rule = async () => {
      await page.getByTestId('fw-add-rule').click()
      await page.getByTestId('fw-f-proto').selectOption('tcp')
      await page.getByTestId('fw-f-dport').fill('443')
      await page.getByTestId('fw-f-source').selectOption('+dc/management')
      await ready(page)
    }
    await rule()
    await shot('dialog-rule')
    await page.getByTestId('fw-cancel').click()
    await page.setViewportSize({ width: 390, height: 844 })
    await rule()
    await shot('dialog-rule-phone')
    await page.getByTestId('fw-cancel').click()
    await page.setViewportSize({ width: 1440, height: 1000 })
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await ready(page)
    await shot('dialog-options')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&case=agent')
    await page.getByTestId('fw-add-alias').click()
    await page.getByTestId('fw-f-name').fill('cache')
    await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await shot('dialog-refused')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&case=none&elsewhere=one-rule')
    await page.reload()
    await pick(page, 'Rule 0', 'delete')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
    await shot('dialog-delete')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&elsewhere=no-rules')
    await page.reload()
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await expect(fact(page, 'closed')).toContainText('as before')
    await ready(page)
    await shot('dialog-closed')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&elsewhere=one-rule&nics=second')
    await page.reload()
    await pick(page, 'Rule 0', 'delete')
    await expect(page.getByTestId('fw-not-filtered')).toHaveText('Not filtered: net1')
    await shot('dialog-nics')
    await page.getByTestId('fw-cancel').click()
    await hook(page, 'vmid=251&elsewhere=one-rule&nics=as-read')
    await page.reload()
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-policy_in').selectOption('REJECT')
    await ready(page)
    await hook(page, 'fail=silent')
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await shot('dialog-unknown')
    await page.getByTestId('fw-cancel').click()
    await page.route('**/vms/node1/251/firewall', (r) => r.fulfill({ status: 503, json: { error: 'cluster_unreachable' } }))
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-dhcp').selectOption('on')
    await ready(page)
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await page.getByTestId('fw-cancel').click()
    await expect(page.getByTestId('fw-blocked')).toContainText('Not known whether it was saved')
    await shot('unsure')
  })
}

test.describe('the last round', () => {
  test('a new rule that is rule 0 already: the button says so, and one other value makes it another rule', async ({ page }) => {
    await start(page)
    const add = async () => { await page.getByTestId('fw-add-rule').click(); await page.getByTestId('fw-f-comment').fill('Once') }
    await add()
    await ready(page)
    await saved(page)
    await add()
    await expect(submit(page)).toHaveAccessibleDescription('The same rule is rule 0 already: change a value.')
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-comment').press('Enter')
    await expect(page.getByRole('dialog')).toBeVisible()
    expect((await writes(page)).length).toBe(1)
    await page.getByTestId('fw-f-comment').fill('Twice')
    await ready(page)
    await saved(page)
    expect((await writes(page)).length).toBe(2)
  })

  test('the same rule in other words: the API says it, with the fix', async ({ page }) => {
    await start(page)
    const add = async (source) => {
      await page.getByTestId('fw-add-rule').click()
      await page.getByTestId('fw-f-source').selectOption({ label: 'Address or network' })
      await page.getByTestId('fw-f-source-text').fill(source)
    }
    await add('10.20.0.5')
    await ready(page)
    await saved(page)
    await add('10.20.0.5/32')
    await expect(page.getByTestId('fw-refusal-why')).toHaveText('Rule: the same rule is rule 0 already')
    await expect(page.getByTestId('fw-refusal-fix')).toHaveText('Change a value, or close this: the rule is in the list.')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
    expect((await writes(page)).length).toBe(1)
  })

  test('Proxmox saved a new rule and answered 500: the dialog cannot send again, and the page shows the rule once', async ({ page }) => {
    await start(page)
    await page.getByTestId('fw-add-rule').click()
    await page.getByTestId('fw-f-comment').fill('Once')
    await ready(page)
    await hook(page, 'fail=saved-500')
    await submit(page).click()
    await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
    await expect(submit(page)).toHaveCount(0)
    await page.keyboard.press('Enter')
    await hook(page, 'fail=none')
    if (await page.getByRole('dialog').count()) await page.getByTestId('fw-cancel').click()
    await expect(page.locator('[data-testid=fw-rule]').filter({ hasText: 'Once' })).toHaveCount(1)
    expect((await writes(page)).length).toBe(1)
  })
})
