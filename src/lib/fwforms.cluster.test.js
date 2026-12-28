// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 3: the dialogs of the cluster's security groups, aliases and IP sets: what they send, what they say, and what cannot be made twice.
import { describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { createFirewallWriter, createPveAdapter } from '../data/pve'
import { blockedBy, checkName, fieldsShown, namedBy, objectChip, planOf, refusal, reservedBy, ruleBody, ruleFields, ruleForm, withObjects } from './fwforms'
import { clusterKey, guestKey } from './fwunsure'

const lab = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-shared.json', import.meta.url), 'utf8'))
const clone = (x) => JSON.parse(JSON.stringify(x))
const notRead = { reason: 'R', fix: 'F' }
const cluster = (change = () => {}) => { const x = clone(lab); change(x); return withObjects(x.firewall, x.objects, notRead) }
const plan = (t, d = cluster(), edits) => planOf({ seen: d, ...t }, d, edits)
const listDigestOf = (x, k) => x[k][0].digest

describe('security groups', () => {
  const d = cluster()
  it('add, comment, delete', () => {
    expect(plan({ op: 'group_add' })).toMatchObject({ title: 'Add security group', submit: 'Add', missing: { field: 'name' }, digest: listDigestOf(d, 'groups'), at: {} })
    expect(plan({ op: 'group_add' }, d, { name: ' Mail ', comment: ' For mail ' })).toMatchObject({ body: { name: 'mail', comment: 'For mail' }, missing: null, object: 'mail', did: 'Add security group mail' })
    const edit = plan({ op: 'group_edit', group: 'webservers' }, d, { comment: 'Web' })
    expect(edit).toMatchObject({ at: { group: 'webservers' }, body: { comment: 'Web' }, changes: [{ key: 'comment', before: 'HTTP and HTTPS from everywhere', after: 'Web' }] })
    expect(Object.keys(edit.form)).toEqual(['comment']) // no new name: Proxmox would write the files of every node and guest
    expect(plan({ op: 'group_edit', group: 'webservers' }).missing.text).toBe('Nothing changed yet.')
    expect(plan({ op: 'group_delete', group: 'spare' })).toMatchObject({ danger: true, what: [['Name', 'spare']], ownName: 'spare', body: {}, at: { group: 'spare' }, missing: null })
  })
  it('of a cluster without any group the digest is null', () => {
    expect(plan({ op: 'group_add' }, cluster((x) => { x.firewall.groups = [] }), { name: 'web' }).digest).toBeNull()
  })
  it('one that is gone says so and sends nothing', () => {
    const now = cluster((x) => { x.firewall.groups = x.firewall.groups.filter((g) => g.group !== 'webservers') })
    for (const op of ['group_edit', 'group_delete', 'rule_add', 'rule_edit', 'rule_delete']) {
      const p = planOf({ op, group: 'webservers', pos: 0, seen: d }, now)
      expect(p.gone, op).toContain('Close this')
      expect(p.body, op).toBeNull()
    }
  })
})

describe('rules of a security group', () => {
  const d = cluster()
  const rules = d.groups.find((g) => g.group === 'webservers').rules
  it('have no interface and are in or out', () => {
    const f = { ...ruleForm(null), iface: 'net0' }
    expect(ruleFields(f, true)).not.toContain('iface')
    expect(fieldsShown('rule_add', f, true)).not.toContain('iface')
    expect(ruleBody(f, true).iface).toBeNull()
    expect(ruleBody(f).iface).toBe('net0') // a guest's
  })
  it('add, edit, move, turn off and delete name the group, and carry the digest of its rules', () => {
    const common = { digest: rules[0].digest, object: 'webservers' }
    expect(plan({ op: 'rule_add', group: 'webservers' }, d, { proto: 'tcp', dport: '443' })).toMatchObject({ ...common, at: { group: 'webservers' }, what: [['Security group', 'webservers']], body: { rule: { dport: '443', iface: null } } })
    expect(plan({ op: 'rule_edit', group: 'webservers', pos: 1 }, d, { comment: 'x' })).toMatchObject({ ...common, at: { group: 'webservers', pos: 1 } })
    expect(plan({ op: 'rule_move', group: 'webservers', pos: 1, up: true }, d)).toMatchObject({ ...common, body: { to: 0 } })
    expect(plan({ op: 'rule_toggle', group: 'webservers', pos: 2 }, d)).toMatchObject({ ...common, op: 'rule_edit', body: { rule: { enable: true, dport: '8080' } } })
    expect(plan({ op: 'rule_delete', group: 'webservers', pos: 0 }, d)).toMatchObject({ ...common, danger: true, ownName: null })
    expect(plan({ op: 'rule_add', group: 'spare' }, d, { proto: 'tcp' }).digest).toBeNull()
  })
  it('a rule that a lost answer saved is not made or moved a second time', () => {
    const add = plan({ op: 'rule_add', group: 'webservers' }, d, { proto: 'tcp', dport: '443' })
    const now = cluster((x) => { x.firewall.groups.find((g) => g.group === 'webservers').rules.unshift({ ...clone(rules[0]), ...add.body.rule }) })
    expect(planOf({ op: 'rule_add', group: 'webservers', seen: d }, now, { proto: 'tcp', dport: '443' }).missing.text).toContain('rule 0 already')
    const moved = cluster((x) => { const r = x.firewall.groups.find((g) => g.group === 'webservers').rules; r.unshift(...r.splice(1, 1)) })
    expect(planOf({ op: 'rule_move', group: 'webservers', pos: 1, up: true, seen: d }, moved).missing.text).toContain('Nothing to change')
  })
})

describe('aliases and IP sets of the cluster', () => {
  const d = cluster()
  it('an alias: a new one is the object of its own check', () => {
    expect(plan({ op: 'alias_add' }, d, { name: 'Shop', cidr: '10.20.6.0/24' })).toMatchObject({ object: 'shop', body: { name: 'shop', cidr: '10.20.6.0/24', comment: null }, digest: listDigestOf(d, 'aliases') })
    expect(plan({ op: 'alias_edit', name: 'partners' }, d, { name: 'friends' })).toMatchObject({ object: 'partners', body: { rename: 'friends', cidr: '10.20.4.0/24' } })
    expect(plan({ op: 'alias_delete', name: 'spare' }, d)).toMatchObject({ ownName: 'spare', at: { name: 'spare' } })
  })
  it('an entry goes with the digest that only /objects has', () => {
    const digest = lab.objects.ipsets.find((s) => s.name === 'suppliers').entries_digest
    expect(digest).toBeTruthy()
    expect(plan({ op: 'entry_add', name: 'suppliers' }, d, { cidr: '10.20.7.1' })).toMatchObject({ digest, object: 'suppliers', at: { name: 'suppliers' } })
    expect(plan({ op: 'entry_edit', name: 'suppliers', cidr: '10.20.0.68' }, d, { nomatch: true })).toMatchObject({ digest })
    expect(plan({ op: 'entry_delete', name: 'suppliers', cidr: 'dc/partners' }, d)).toMatchObject({ digest, body: { cidr: 'dc/partners' } })
    expect(plan({ op: 'entry_add', name: 'printers' }, d, { cidr: '10.20.7.1' }).digest).toBeNull()
  })
  it('what an IP set ipfilter-net<n> of the cluster holds has a comment only, by dc/ or bare and not by guest/', () => {
    const sets = (cidr) => [{ name: 'ipfilter-net0', entries: [{ cidr }] }]
    expect(reservedBy(sets('dc/spare'), 'spare', 'dc')).toEqual(['ipfilter-net0'])
    expect(reservedBy(sets('guest/spare'), 'spare', 'dc')).toEqual([])
    const now = cluster((x) => { x.firewall.ipsets.push({ ...clone(x.firewall.ipsets[0]), name: 'ipfilter-net0', entries: [{ cidr: 'dc/spare', nomatch: false, comment: null, errors: null }] }) })
    expect(Object.keys(plan({ op: 'alias_edit', name: 'spare' }, now).form)).toEqual(['comment'])
  })
})

describe('what /firewall/objects adds', () => {
  it('nothing can be changed while it was not read', () => {
    const d = withObjects(lab.firewall, null, notRead)
    expect(d.writable).toBe(false)
    expect(blockedBy(d, { allowed: true, reason: null }, 'cluster')).toEqual([notRead])
    expect(withObjects({ ...lab.firewall, ipsets: null }, lab.objects, notRead).ipsets).toBeNull()
    expect(blockedBy({ writable: false }, { allowed: true, reason: null }, 'cluster')[0].reason).toContain('the cluster\'s firewall')
  })
  it('the chip of what cannot be changed', () => {
    const chip = (list, name) => objectChip(lab.objects[list].find((o) => (o.name ?? o.group) === name))
    // what rules of the cluster or Proxmox itself use can be changed since phase 4: the doors to the nodes decide, at the change
    expect(chip('aliases', 'office')).toBeNull()
    expect(chip('ipsets', 'management')).toBeNull()
    expect(objectChip({ uses: { rules: [{ level: 'vnet' }], guests: [] }, write_blocked: { check: 'reaches_vnet', reason: 'Rule 0 of the VNet vnet1 names it.', fix: 'Change it in Proxmox.' } })).toEqual({ tone: 'none', label: 'Used by VNet rules', why: ['Rule 0 of the VNet vnet1 names it. Change it in Proxmox.'] })
    expect(chip('aliases', 'spare')).toBeNull()
    expect(objectChip({ uses: { rules: [], guests: [] }, write_blocked: { check: 'usage_unknown' } })).toEqual({ tone: 'unknown', label: 'Use not known', why: [] })
    expect(objectChip({ write_blocked: { check: 'console_guest' } }).label).toBe('Used by Overvisor\'s guest')
    expect(objectChip(undefined)).toMatchObject({ tone: 'unknown', why: [expect.stringContaining('Change it in Proxmox.')] }) // the API left it out
  })
  it('when nobody can tell who uses one, nothing can be changed: it is the page\'s own reason', () => {
    const no = { check: 'usage_unknown', reason: 'It cannot be told who uses it. Not read: the rules of node4.', fix: 'Check that.' }
    const d = cluster((x) => { x.objects.aliases[2].write_blocked = no })
    expect(d.writable).toBe(false)
    expect(blockedBy(d, { allowed: true, reason: null }, 'cluster')).toEqual([{ reason: 'Who uses the security groups, aliases and IP sets cannot be told. Not read: the rules of node4.', fix: 'Check that.' }])
    const guard = { check: 'guard_not_set', reason: 'G', fix: 'H' }
    expect(cluster((x) => { Object.assign(x.objects, { writable: false, write_blocked: guard }); x.objects.aliases[2].write_blocked = no }).write_blocked).toEqual(guard)
    expect(cluster().writable).toBe(true)
  })
})

describe('what names an alias or an IP set in the groups and sets of the cluster', () => {
  const d = (rules, entries) => ({ groups: [{ group: 'web', rules }], ipsets: [{ name: 'shops', entries }] })
  const of = (kind, name, rule, cidr) => namedBy(d(rule ? [{ source: null, dest: null, ...rule }] : [], cidr ? [{ cidr }] : []), kind, name).by.length
  it('in every form a name can have', () => {
    for (const v of ['spare', 'dc/spare', 'DC/Spare', '10.20.0.1, dc/spare', '10.20.0.1,spare ']) {
      expect(of('alias', 'spare', { source: v }), v).toBe(1)
      expect(of('alias', 'Spare', { dest: v }), v).toBe(1)
      expect(of('ipset', 'spare', { source: v }), v).toBe(0)
    }
    for (const v of ['+spare', '+dc/spare', '+DC/SPARE', '10.20.0.1, +spare']) {
      expect(of('ipset', 'spare', { source: v }), v).toBe(1)
      expect(of('alias', 'spare', { source: v }), v).toBe(0)
    }
    for (const v of ['spares', 'guest/spare', 'sdn/spare', '10.20.0.0/24', '2001:db8::/32']) expect(of('alias', 'spare', { source: v }), v).toBe(0)
    expect(of('alias', 'spare', null, 'dc/spare')).toBe(1)
    expect(of('alias', 'spare', null, 'spare')).toBe(1)
  })
  it('each group and set once, with the numbers of the rules', () => {
    const r = (source, pos) => ({ source, dest: source, pos })
    expect(namedBy(d([r('dc/spare', 0), r('x', 1), r('spare', 2)], [{ cidr: 'spare' }, { cidr: 'dc/spare' }]), 'alias', 'spare')).toEqual({ by: [{ kind: 'group', name: 'web', rules: [0, 2] }, { kind: 'ipset', name: 'shops', rules: [] }], partial: false })
  })
  it('what was not read is not "nothing"', () => {
    for (const x of [{ groups: null, ipsets: [] }, { groups: [], ipsets: null }, d(null, []), d([], null)]) expect(namedBy(x, 'alias', 'spare')).toEqual({ by: [], partial: true })
  })
})

describe('refusals', () => {
  const said = (code, body, asked = true) => refusal({ code, body }, asked, 'cluster')
  it('name what uses it, wherever that is', () => {
    const used_by = [{ group: 'webservers', rule: 1 }, { ipset: 'suppliers', cidr: 'dc/partners' }, { vmid: 251, node: 'node1', name: 'web1', rule: 2 }, { vmid: 251, node: 'node1', name: 'web1', ipset: 'members', cidr: 'dc/a' }]
    expect(said('in_use', { used_by }).why).toBe('It is used by rule 1 of security group webservers; IP set suppliers, entry dc/partners; rule 2 of guest web1; IP set members of guest web1, entry dc/a.')
    expect(said('in_use', { used_by: Array.from({ length: 13 }, (_, i) => ({ group: 'g1', rule: i })) }).why).toContain('rule 9 of security group g1 and 3 more.')
    expect(said('in_use', { used_by: used_by.slice(2, 3), detail: 'This name is still used by rule 2 of guest 251 (web1): there it means SDN\'s IP set, and would mean the cluster\'s instead' }))
      .toMatchObject({ check: 'Name is used', why: 'The name is used by rule 2 of guest web1. There it means SDN\'s IP set, and would mean the cluster\'s instead.' })
  })
  it('never speak of a guest where the cluster is meant', () => {
    expect(said('changed', {}).why).toBe('The cluster\'s firewall was changed in the meantime. Nothing was saved.')
    expect(said('not_empty', { rules: 1 })).toMatchObject({ why: 'This security group still has 1 rule.', fix: 'Remove its rules first.' })
    expect(said('not_empty', { rules: 3 }).why).toContain('3 rules')
    for (const [code, body, asked] of [['writes_not_configured', { detail: 'No.' }, true], ['pve_unauthorized', { upstream_status: 403 }, false], ['confirm_needed', {}, false]]) expect(JSON.stringify(said(code, body, asked))).not.toMatch(/this guest|the guest/)
    expect(said('pve_unauthorized', {}, false).fix).toContain('Sys.Modify')
    for (const check of ['usage_unknown', 'reaches_vnet']) expect(checkName(check)).toMatch(/^Lockout guard: /)
  })
})

describe('the requests', () => {
  it('every operation goes to its own route, and the check to one', async () => {
    const fetch = vi.fn(async () => new Response('{"ok":true}'))
    const w = createFirewallWriter({ base: '/x', fetch }).cluster
    const G = { group: 'web' }, R = { group: 'web', pos: 2 }, N = { name: 'a1' }
    const routes = { group_add: [{}, 'POST /groups'], group_edit: [G, 'PUT /groups/web'], group_delete: [G, 'DELETE /groups/web'], rule_add: [G, 'POST /groups/web/rules'], rule_edit: [R, 'PUT /groups/web/rules/2'],
      rule_move: [R, 'POST /groups/web/rules/2/move'], rule_delete: [R, 'DELETE /groups/web/rules/2'], alias_add: [{}, 'POST /aliases'], alias_edit: [N, 'PUT /aliases/a1'], alias_delete: [N, 'DELETE /aliases/a1'],
      ipset_add: [{}, 'POST /ipsets'], ipset_edit: [N, 'PUT /ipsets/a1'], ipset_delete: [N, 'DELETE /ipsets/a1'], entry_add: [N, 'POST /ipsets/a1/entries'], entry_edit: [N, 'PUT /ipsets/a1/entries'], entry_delete: [N, 'DELETE /ipsets/a1/entries'] }
    for (const [op, [at, want]] of Object.entries(routes)) {
      await w.change(op, at, { digest: 'd' })
      const [url, init] = fetch.mock.lastCall
      expect(`${init.method} ${url}`).toBe(want.replace(' ', ' /x/firewall'))
      expect(JSON.parse(init.body)).toEqual({ digest: 'd' })
      await w.check(op, at, { digest: 'd' })
      expect(fetch.mock.lastCall[0]).toBe('/x/firewall/check')
      expect(JSON.parse(fetch.mock.lastCall[1].body)).toEqual({ op, ...at, digest: 'd' })
    }
    await expect(w.change('group_delete', { group: '../aliases' }, {})).rejects.toThrow(TypeError)
  })
  it('an answer without its data was not read', async () => {
    const reader = createPveAdapter({ base: '', quiet: true, fetch: async () => new Response('{"data":{}}') })
    await expect(reader.getFirewallObjects()).rejects.toThrow()
    await expect(reader.getFirewallChoices()).rejects.toThrow()
  })
})

it('what is not known of the cluster\'s objects is not a guest\'s matter', () => {
  expect(clusterKey()).not.toBe(guestKey(251))
})
