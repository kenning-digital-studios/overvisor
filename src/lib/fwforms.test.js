// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { blockedBy, checkName, closedChip, defaultText, fieldErrors, fieldsShown, filtersAfter, listDigest, outcomeUnknown, planOf, refusal, relocate, reservedBy, reservedNic, ruleBody, ruleFields, ruleForm, ruleText, staysClosed } from './fwforms'
import { dated, guestStatus, levelRows, refFilters } from './firewall'
import { healthy } from './fwhealthy.test-util'

const lab = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8'))
const clone = (x) => JSON.parse(JSON.stringify(x))
// web1 with an ordinary IP set that has entries, as in the contract test: its own `ipfilter-net0` is reserved by Proxmox
const web1 = clone(lab.vms[251])
web1.ipsets.push({ ...clone(web1.ipsets[0]), name: 'members', comment: 'Web servers', entries_digest: 'e5' })
const row = (over) => ({ type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: 'tcp', source: null, dest: null, sport: null, dport: '443', iface: null, log: null, icmp_type: null, comment: null, digest: 'd1', ...over })
const guest = (rules, more = {}) => ({ ...clone(web1), rules, ...more })
const plan = (t, d, edits) => planOf({ seen: d, ...t }, d, edits)

describe('rules', () => {
  const d = guest([row({ dport: '22' }), row({ comment: 'Web' }), row({ type: 'group', action: 'webservers', proto: null, dport: null })])

  it('a new rule sends every value of the API and nothing for what the form does not have', () => {
    const p = plan({ op: 'rule_add' }, d, { proto: 'tcp', dport: ' 443 ', macro: '' })
    expect(p).toMatchObject({ submit: 'Add as rule 0', digest: 'd1', missing: null, danger: false })
    expect(p.body).toEqual({ rule: { type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: 'tcp', source: null, dest: null, sport: null, dport: '443', iface: null, log: null, comment: null } })
    expect(plan({ op: 'rule_add' }, guest([])).digest).toBeNull()
  })
  it('a macro has no protocol or ports, a group only an interface and a comment, and only some protocols have ports', () => {
    const f = { ...ruleForm(null), proto: 'tcp', dport: '443', source: '10.20.0.5' }
    expect(ruleBody({ ...f, macro: 'HTTPS' })).toMatchObject({ macro: 'HTTPS', proto: null, dport: null, source: '10.20.0.5' })
    expect(ruleBody({ ...f, type: 'group', group: 'webservers', iface: 'net0' })).toEqual({ type: 'group', action: 'webservers', enable: true, macro: null, proto: null, source: null, dest: null, sport: null, dport: null, iface: 'net0', log: null, comment: null })
    expect(ruleBody({ ...f, proto: 'gre' }).dport).toBeNull()
    expect(ruleFields({ ...f, proto: 'sctp' })).toContain('dport')
    expect(plan({ op: 'rule_add' }, d, { type: 'group' }).missing).toEqual({ text: 'Choose a security group.', field: 'group' })
  })
  it('an edit starts from the rule, lists only what changes, and is nothing without a change', () => {
    expect(plan({ op: 'rule_edit', pos: 1 }, d).missing.text).toBe('Nothing changed yet.')
    const p = plan({ op: 'rule_edit', pos: 1 }, d, { dport: '8443' })
    expect(p.changes).toEqual([{ key: 'dport', label: 'Dest. port', before: '443', after: '8443' }])
    expect(p.at).toEqual({ pos: 1 })
    expect(p.body.rule).toMatchObject({ dport: '8443', comment: 'Web' })
  })
  it('on and off sends the rule as it is; an unknown switch can only be turned on', () => {
    expect(plan({ op: 'rule_toggle', pos: 2 }, d)).toMatchObject({ op: 'rule_edit', submit: 'Turn off', body: { rule: { type: 'group', action: 'webservers', enable: false } } })
    expect(plan({ op: 'rule_toggle', pos: 0 }, guest([row({ enable: null })]))).toMatchObject({ submit: 'Turn on', body: { rule: { enable: true } }, changes: [{ before: 'Unknown', after: 'Yes' }] })
  })
  it('turned off by somebody else in the meantime: nothing is left to do, and it is not turned on again', () => {
    const p = planOf({ op: 'rule_toggle', pos: 0, seen: guest([row(), row({ dport: '1' })]) }, guest([row({ enable: false }), row({ dport: '1' })]))
    expect(p.body.rule.enable).toBe(false)
    expect(p.missing.text).toBe('The rule is off already.')
  })
  it('move: one up or down, or where the person says', () => {
    expect(plan({ op: 'rule_move', pos: 1, up: true }, d).body).toEqual({ to: 0 })
    expect(plan({ op: 'rule_move', pos: 1 }, d).body).toEqual({ to: 2 })
    expect(plan({ op: 'rule_move', pos: 0 }, d, { to: '2' })).toMatchObject({ body: { to: 2 }, changes: [{ label: 'Position', before: '0', after: '2' }] })
  })
  it('"Move up" and "Move down" stand for the place they named: a rule that somebody or a lost answer put there has nothing left to do', () => {
    const [a, b, c] = [row({ dport: '1' }), row({ dport: '2' }), row({ dport: '3' })]
    const move = (t, now, edits) => planOf({ op: 'rule_move', ...t }, guest(now), edits)
    expect(move({ pos: 1, up: true, seen: guest([a, b, c]) }, [b, a, c]).missing.text).toBe('Nothing to change: the rule is at position 0 already.')
    expect(move({ pos: 0, seen: guest([a, b, c]) }, [b, c, a], { to: '2' }).missing.text).toBe('Nothing to change: the rule is at position 2 already.')
    // somebody else added a rule above: the place stays, and the facts say from where to where
    expect(move({ pos: 1, seen: guest([a, b, c]) }, [row({ dport: '9' }), a, b, c])).toMatchObject({ missing: { text: 'Nothing to change: the rule is at position 2 already.' } })
    expect(move({ pos: 1, up: true, seen: guest([a, b, c]) }, [row({ dport: '9' }), a, b, c])).toMatchObject({ at: { pos: 2 }, body: { to: 0 }, missing: null })
    // the list became shorter
    expect(move({ pos: 1, seen: guest([a, b, c]) }, [a, b]).body).toEqual({ to: 1 })
  })
  it('a move that was made is known by the order of the rules, also when some are equal', () => {
    const [a, b, c] = [row(), row({ dport: '1' }), row({ dport: '2' })]
    const t = { op: 'rule_move', pos: 0, seen: guest([a, b, a, c]) }
    expect(planOf(t, t.seen, { to: '3' }).missing).toBeNull()
    expect(planOf(t, guest([b, a, c, a]), { to: '3' }).missing.text).toBe('Nothing to change: the rules are in that order already.')
  })
  it('a dialog whose rule or entry is gone keeps the word on its button, and its colour', () => {
    const at = (t) => { const p = planOf({ pos: 0, name: 'members', cidr: '10.9.9.9', seen: d, ...t }, { ...d, rules: [], aliases: [] }); expect(p.gone, t.op).not.toBeNull(); return [p.submit, p.danger] }
    expect(at({ op: 'rule_delete' })).toEqual(['Delete', true])
    expect(at({ op: 'entry_delete' })).toEqual(['Delete', true])
    expect(at({ op: 'alias_delete', name: 'balancer' })).toEqual(['Delete', true])
    expect(at({ op: 'rule_move' })).toEqual(['Move', false])
    expect(at({ op: 'rule_toggle' })).toEqual(['Turn off', false])
    expect(at({ op: 'rule_edit' })).toEqual(['Save', false])
    expect(at({ op: 'entry_add', name: 'nothing' })).toEqual(['Add', false])
  })
  it('a rule in one line', () => {
    expect(ruleText(row({ source: '+dc/management', iface: 'net0' }))).toBe('In ACCEPT tcp from +dc/management to anywhere port 443, net0')
    expect(ruleText(row({ proto: 'icmp', dport: null, icmp_type: 'echo-request', enable: false, comment: 'Ping' }))).toBe('In ACCEPT icmp type echo-request, off, comment: Ping')
    expect(ruleText(row({ enable: null }))).toContain('not known whether it is on')
  })
})

describe('the firewall changes while a dialog is open', () => {
  const was = [row({ dport: '22' }), row({ dport: '80' }), row({ dport: '443' })]
  it('the rule is found by what it says, not by its number', () => {
    expect(relocate(was, 1, [row({ dport: '1' }), ...was])).toBe(2)
    expect(relocate(was, 1, [was[0], row({ dport: '81' }), was[2]])).toBe(1)
    expect(relocate(was, 1, [was[0], was[2]])).toBeNull()
    expect(relocate(was, 1, [was[2], row({ dport: '81' }), was[0]])).toBeNull()
    const twins = [row(), row(), row({ dport: '1' })]
    expect(relocate(twins, 1, twins)).toBe(1)
  })
  it('one of several equal rules is gone: which one cannot be told', () => {
    const twins = [row(), row(), row({ dport: '1' })]
    for (const pos of [0, 1]) expect(relocate(twins, pos, twins.slice(1))).toBeNull()
    expect(relocate(twins, 0, [row(), ...twins])).toBe(0)
    // edited where it stands is not gone
    expect(relocate(twins, 1, [twins[0], row({ comment: 'x' }), twins[2]])).toBe(1)
    expect(planOf({ op: 'rule_delete', pos: 0, seen: guest(twins) }, guest(twins.slice(1)))).toMatchObject({ body: null, gone: expect.stringContaining('changed or deleted') })
  })
  it('the person\'s edits stay, the rest follows the new values, digest and position too', () => {
    const now = guest([row({ dport: '1', digest: 'd2' }), row({ dport: '22', digest: 'd2' }), row({ dport: '80', digest: 'd2' }), row({ digest: 'd2' })])
    expect(planOf({ op: 'rule_edit', pos: 1, seen: guest(was) }, now, { comment: 'Mine' })).toMatchObject({ at: { pos: 2 }, digest: 'd2', body: { rule: { dport: '80', comment: 'Mine' } } })
    const edited = guest([was[0], row({ dport: '80', source: '10.20.0.9', digest: 'd2' }), was[2]])
    expect(planOf({ op: 'rule_edit', pos: 1, seen: guest(was) }, edited, { comment: 'Mine' }).body.rule).toMatchObject({ source: '10.20.0.9', comment: 'Mine' })
  })
  it('what is gone, or could not be read, blocks the dialog', () => {
    const gone = { body: null }
    expect(planOf({ op: 'rule_delete', pos: 1, seen: guest(was) }, guest([was[0]]))).toMatchObject({ ...gone, gone: expect.stringContaining('changed or deleted in the meantime') })
    expect(planOf({ op: 'rule_delete', pos: 1, seen: guest(was) }, guest(null))).toMatchObject(gone)
    expect(planOf({ op: 'options', seen: web1 }, { ...web1, options: null })).toMatchObject(gone)
    expect(planOf({ op: 'alias_edit', name: 'balancer', seen: web1 }, { ...web1, aliases: [] })).toMatchObject(gone)
    expect(planOf({ op: 'entry_delete', name: 'members', cidr: '10.9.9.9', seen: web1 }, web1)).toMatchObject(gone)
  })
})

describe('options, aliases, IP sets', () => {
  it('options: only what changed is sent, a default is "unset"', () => {
    expect(plan({ op: 'options' }, web1).missing.text).toBe('Nothing changed yet.')
    const d = clone(web1)
    d.options.values.macfilter = true
    d.options.set.push('macfilter')
    const p = plan({ op: 'options' }, d, { policy_in: 'REJECT', macfilter: '', dhcp: 'off' })
    expect(p.body).toEqual({ set: { policy_in: 'REJECT', dhcp: false }, unset: ['macfilter'] })
    expect(p.changes.map((c) => [c.label, c.before, c.after])).toEqual([['Policy in', 'DROP', 'REJECT'], ['Allow DHCP', 'Default', 'Off'], ['MAC filter', 'On', 'Default']])
    expect(p.digest).toBe(web1.options.digest)
  })
  it('back to a default that is known: "After" says the value', () => {
    const p = plan({ op: 'options' }, web1, { enable: '', policy_in: '' })
    expect(p.changes.map((c) => [c.label, c.before, c.after])).toEqual([['Firewall', 'On', 'Off (default)'], ['Policy in', 'DROP', 'DROP (default)']])
    expect([defaultText('policy_out'), defaultText('dhcp')]).toEqual(['Proxmox\'s default (ACCEPT)', 'Proxmox\'s default'])
  })
  it('the IP filter is not in the form and never sent', () => {
    expect(plan({ op: 'options' }, web1).form).not.toHaveProperty('ipfilter')
    expect(plan({ op: 'options' }, web1, { ipfilter: 'off' }).body).toEqual({ set: {}, unset: [] })
  })
  it('an IP set ipfilter-net<n>: only its comment can be changed', () => {
    expect(['ipfilter-net0', 'IPFILTER-net12', 'ipfilter-net', 'ipfilter-net0x', 'my-ipfilter-net0', 'members', null].map(reservedNic)).toEqual(['net0', 'net12', null, null, null, null, null])
    const p = plan({ op: 'ipset_edit', name: 'ipfilter-net0' }, web1, { comment: 'Mine' })
    expect(p.form).toEqual({ comment: 'Mine' })
    expect(p.body).toEqual({ comment: 'Mine' })
    expect(plan({ op: 'ipset_edit', name: 'members' }, web1).form).toHaveProperty('name')
  })
  it('an alias that an entry of an IP set ipfilter-net<n> names: which sets, and only its comment can be changed', () => {
    const sets = (...entries) => entries.map(([name, ...cidrs]) => ({ name, entries: cidrs.map((cidr) => ({ cidr })) }))
    const all = sets(['members', 'guest/spare'], ['ipfilter-net1', '10.20.0.5', 'Spare'], ['ipfilter-net0', 'GUEST/spare'], ['ipfilter-net2', 'dc/spare', 'spares'])
    expect(reservedBy(all, 'spare')).toEqual(['ipfilter-net0', 'ipfilter-net1'])
    expect([reservedBy(all, 'balancer'), reservedBy(null, 'spare'), reservedBy([{ name: 'ipfilter-net0', entries: null }], 'spare')]).toEqual([[], [], []])
    const d = clone(web1)
    const cidr = d.aliases[0].cidr
    expect(plan({ op: 'alias_edit', name: 'balancer' }, d).form).toEqual({ name: 'balancer', cidr, comment: '' })
    d.ipsets[0].entries.push({ cidr: 'guest/balancer', nomatch: false, comment: null, errors: null })
    const p = plan({ op: 'alias_edit', name: 'balancer' }, d, { comment: 'Mine' })
    expect(p).toMatchObject({ form: { comment: 'Mine' }, missing: null })
    expect(p.form).toEqual({ comment: 'Mine' })
    expect(p.body).toEqual({ cidr, comment: 'Mine' })
    expect(p.changes.map((c) => c.key)).toEqual(['comment'])
    // it became one while the dialog was open: what was typed stays on the screen and is sent, so that the API's refusal has its field
    const typed = plan({ op: 'alias_edit', name: 'balancer' }, d, { name: 'front', cidr: '10.20.0.99' })
    expect(typed.form).toEqual({ name: 'front', cidr: '10.20.0.99', comment: '' })
    expect(typed.body).toEqual({ cidr: '10.20.0.99', comment: null, rename: 'front' })
  })
  it('a name is in the table and in the message, never in the title: it can be too long for one', () => {
    const cidr = web1.ipsets[1].entries[0].cidr
    for (const [t, title, what, did] of [
      [{ op: 'alias_delete', name: 'balancer' }, 'Delete alias', [['Name', 'balancer']], 'Delete alias balancer'], [{ op: 'alias_edit', name: 'balancer' }, 'Edit alias', [['Alias', 'balancer']], 'Edit alias balancer'],
      [{ op: 'ipset_delete', name: 'members' }, 'Delete IP set', [['Name', 'members']], 'Delete IP set members'], [{ op: 'entry_add', name: 'members' }, 'Add entry', [['IP set', 'members']], 'Add entry to members'],
      [{ op: 'entry_delete', name: 'members', cidr }, 'Delete entry', [['IP set', 'members'], ['Entry', cidr]], `Delete entry ${cidr} of members`],
    ]) expect(plan(t, web1)).toMatchObject({ title, what, did })
  })
  it('names are sent in lower case, a rename only when there is one', () => {
    expect(plan({ op: 'alias_add' }, web1, { name: ' Cache ', cidr: '10.20.0.90' })).toMatchObject({ digest: listDigest(web1.aliases), body: { name: 'cache', cidr: '10.20.0.90', comment: null }, missing: null })
    expect(plan({ op: 'alias_add' }, web1, { name: 'cache' }).missing.field).toBe('cidr')
    expect(plan({ op: 'alias_edit', name: 'balancer' }, web1, { comment: 'New' }).body).toEqual({ cidr: '10.20.0.80', comment: 'New' })
    expect(plan({ op: 'alias_edit', name: 'balancer' }, web1, { name: 'front' }).body.rename).toBe('front')
    expect(plan({ op: 'alias_edit', name: 'balancer' }, web1, { name: 'BALANCER' }).missing.text).toBe('Nothing changed yet.')
    expect(plan({ op: 'ipset_add' }, { ...web1, ipsets: [] }, { name: 'office' })).toMatchObject({ digest: null, body: { name: 'office', comment: null } })
  })
  it('a deletion of an alias or IP set asks for its own name, one of an entry does not', () => {
    expect(plan({ op: 'alias_delete', name: 'balancer' }, web1)).toMatchObject({ danger: true, ownName: 'balancer', body: {} })
    expect(plan({ op: 'ipset_delete', name: 'members' }, web1).ownName).toBe('members')
    const set = web1.ipsets[1]
    expect(plan({ op: 'entry_delete', name: set.name, cidr: set.entries[0].cidr }, web1)).toMatchObject({ danger: true, ownName: null, digest: set.entries_digest, body: { cidr: set.entries[0].cidr } })
  })
  it('entries go by the digest of their set', () => {
    const set = web1.ipsets[1]
    expect(plan({ op: 'entry_add', name: set.name }, web1, { cidr: 'dc/office' })).toMatchObject({ digest: set.entries_digest, at: { name: set.name }, body: { cidr: 'dc/office', nomatch: false, comment: null } })
    expect(plan({ op: 'entry_edit', name: set.name, cidr: set.entries[0].cidr }, web1, { nomatch: !set.entries[0].nomatch }).changes).toHaveLength(1)
  })
})

describe('what the check says', () => {
  const vm = { node: 'node1', vmid: 251, status: 'running' }
  it('filtering afterwards, with the reasons of phase 1; a stopped guest filters nothing now', () => {
    expect(filtersAfter({ filters_now: true, why: [] }, web1, vm).label).toBe('Filtering')
    expect(filtersAfter({ filters_now: true, why: [] }, web1, { ...vm, status: 'stopped' })).toMatchObject({ tone: 'none', label: 'Filters when it runs' })
    const off = filtersAfter({ filters_now: false, why: ['guest_off'] }, web1, vm)
    expect(off).toMatchObject({ tone: 'warn', label: 'Not filtering' })
    expect(off.why).toHaveLength(1)
    expect(filtersAfter({ filters_now: false, why: ['unknown'] }, web1, vm).tone).toBe('unknown')
  })
  it('a NIC that is not filtered: afterwards what the page says of the same guest', () => {
    const nic = (key, firewall) => ({ key, bridge: 'vmbr0', firewall })
    const after = (d, left, status = 'running') => filtersAfter({ filters_now: true, why: [], unfiltered_nics: left }, d, { ...vm, status })
    for (const nics of [[nic('net0', true), nic('net1', false)], [nic('net0', false), nic('net1', true), nic('net2', false), nic('net10', false)]]) {
      const left = nics.filter((n) => !n.firewall).map((n) => n.key)
      const d = { ...web1, nics }
      for (const status of ['running', 'stopped']) {
        expect(after(d, left, status)).toEqual(guestStatus({ ...d, vmid: 251, node: 'node1', status }, { clusterEnabled: true, errors: [] }))
      }
    }
    const two = { ...web1, nics: [nic('net0', true), nic('net1', false)] }
    expect(after(two, ['net1'])).toEqual({ tone: 'warn', label: 'Filtering on 1 of 2 NICs', why: ['not on net1: no firewall flag'] })
    for (const left of [null, [], undefined]) expect(after(two, left)).toEqual({ tone: 'good', label: 'Filtering', why: [] })
    // the page's NICs are older than the check, or were not read: no count is invented
    for (const nics of [null, [nic('net0', true)]]) expect(after({ ...web1, nics }, ['net1'])).toEqual({ tone: 'warn', label: 'Not filtering on every NIC', why: ['not on net1: no firewall flag'] })
    expect(filtersAfter({ filters_now: false, why: ['guest_off'], unfiltered_nics: ['net1'] }, two, vm)).toMatchObject({ tone: 'warn', label: 'Not filtering' })
  })
  it('every refusal says which check, why and how to fix it', () => {
    const codes = ['lockout_guard', 'invalid', 'changed', 'in_use', 'not_empty', 'locked', 'moved', 'not_found', 'confirm_needed', 'confirm_mismatch', 'pve_refused', 'write_uncertain', 'audit_failed', 'rate_limited',
      'forbidden', 'csrf', 'unauthenticated', 'signed_out', 'writes_not_configured', 'pve_error', 'pve_unauthorized', 'cluster_unreachable', 'network', 'something_new']
    for (const code of codes) {
      const no = refusal({ code, message: 'm', body: { check: 'guard_not_set', reason: 'Why.', fix: 'Fix.', detail: 'Detail', entries: 1, used_by: [] } })
      for (const k of ['check', 'why', 'fix']) expect(no[k], `${code} ${k}`).toMatch(/\S/)
      expect(no.why).not.toMatch(/\.\.$/)
    }
    expect(refusal({ code: 'in_use', body: { used_by: [{ rule: 0 }, { ipset: 'office', cidr: 'guest/a' }] } }).why).toBe('It is used by rule 0; IP set office, entry guest/a.')
    expect(refusal({ code: 'network' }, true).why).toContain('Nothing was sent')
    expect(refusal({ code: 'network' }).why).toContain('not known')
  })
  it('an error of Proxmox after which the firewall is another one: its words, and what was found', () => {
    const body = { upstream_status: 500, detail: 'Proxmox answered 500 (disk full), and this guest\'s firewall is not what it was before. It is not known whether this change was saved. It was not sent again: look at the current values before you try again.' }
    const e = { code: 'write_uncertain', status: 504, body }
    expect(outcomeUnknown(e)).toBe(true)
    expect(refusal(e)).toEqual({ check: 'Proxmox answered with an error', fix: 'Look at the values on the page before you try again.',
      why: 'Proxmox answered 500 (disk full), and this guest\'s firewall is not what it was before. It was not sent again. Whether the change was saved is not known.' })
    expect(refusal({ ...e, body: { upstream_status: 596, detail: 'Proxmox answered 596: it is not known whether the change was saved.' } }).why).toBe('Proxmox answered 596. It was not sent again. Whether the change was saved is not known.')
  })
  it('a new rule that is rule 0 already: said, and not sent; with one other value it is another rule', () => {
    const first = { ...ruleBody(ruleForm(null)), comment: 'Web', icmp_type: null, pos: 0, digest: 'd' }
    const at = (rules, edits) => planOf({ op: 'rule_add', seen: { ...web1, rules } }, { ...web1, rules }, edits).missing
    expect(at([first], { comment: ' Web ' })).toEqual({ text: 'The same rule is rule 0 already: change a value.' })
    for (const edits of [{ comment: 'web' }, { comment: 'Web', enable: false }, { comment: 'Web', action: 'DROP' }, { comment: 'Web', iface: 'net0' }]) expect(at([first], edits), JSON.stringify(edits)).toBe(null)
    expect(at([{ ...first, icmp_type: 'any' }], { comment: 'Web' })).toBe(null)
    expect(at([{ ...first, comment: 'x' }, first], { comment: 'Web' })).toBe(null)
    expect(at([], { comment: 'Web' })).toBe(null)
    expect(refusal({ code: 'invalid', body: { detail: 'Not sent to Proxmox: rule: the same rule is rule 0 already', errors: { rule: 'the same rule is rule 0 already' } } }, true).fix).toBe('Change a value, or close this: the rule is in the list.')
  })
  it('does it stay closed? Only when nothing came in before and nothing does afterwards', () => {
    const inbound = { policy_in: 'DROP', accept_rules: [], closed_by: null, filters_now: true, why: [] }
    const say = (more, was_closed = true, confirm_needed = false) => staysClosed({ was_closed, confirm_needed, inbound_after: { ...inbound, ...more } })
    expect(say({})).toBe(true)
    expect(say({ policy_in: 'ACCEPT', closed_by: { pos: 0, group: null } })).toBe(true)
    expect(say({ filters_now: false, why: ['cluster_off'] })).toBe(true)
    for (const more of [{ accept_rules: [1] }, { policy_in: 'ACCEPT' }, { filters_now: false, why: ['cluster_off', 'guest_off'] }]) expect(say(more), JSON.stringify(more)).toBe(false)
    expect(say({}, false)).toBe(false)
    expect(say({}, true, true)).toBe(false)
  })
  it('the words of a guest that accepts nothing: "once it filters" when nothing is filtered or that is not known', () => {
    const say = (why, unfiltered_nics, before = false) => closedChip({ filters_now: !why.length, why, unfiltered_nics }, before)
    expect(say([], [])).toEqual({ tone: 'warn', label: 'No inbound connection will be accepted' })
    expect(say([], ['net1'])).toEqual({ tone: 'warn', label: 'No inbound connection will be accepted on the filtered NICs' })
    expect(say([], ['net1'], true)).toEqual({ tone: 'none', label: 'No inbound connection is accepted on the filtered NICs, as before' })
    for (const why of [[], ['service_down']]) expect(say(why, null, true).label).toBe('No inbound connection is accepted, as before')
    for (const [why, left, where] of [[['cluster_off'], [], ''], [['unknown'], null, ''], [['nic_off'], [], ''], [['nic_off'], ['net0'], ''], [['cluster_off', 'nic_off'], ['net0', 'net1'], ''], [['cluster_off'], ['net1'], ' on the filtered NICs']]) {
      expect(say(why, left)).toEqual({ tone: 'warn', label: `No inbound connection would be accepted${where} once it filters` })
      expect(say(why, left, true)).toEqual({ tone: 'none', label: `No inbound connection would be accepted${where} once it filters, as before` })
    }
  })
  it('an alias that a rule names gets no address of the other IP version: the reason is said', () => {
    const body = { used_by: [{ rule: 0 }, { rule: 3 }], detail: 'This alias is still used by rule 0, rule 3: a rule that names it would mix IPv4 and IPv6' }
    expect(refusal({ code: 'in_use', body }, true)).toEqual({ check: 'Still used', why: 'It is used by rule 0; rule 3. A rule that names it would mix IPv4 and IPv6.', fix: 'Change or delete what uses it first.' })
  })
  it('a new name that a rule has without a scope: what it means now, and that another name helps', () => {
    const body = { used_by: [{ rule: 0 }, { ipset: 'members', cidr: 'office' }], detail: "This name is still used by rule 0, IP set members: there it means the cluster's alias, and would mean this guest's instead" }
    expect(refusal({ code: 'in_use', body }, true)).toEqual({ check: 'Name is used', why: "The name is used by rule 0; IP set members, entry office. There it means the cluster's alias, and would mean this guest's instead.",
      fix: 'Choose another name, or change what uses it first.' })
  })
  it('was it saved? Not known when no answer came, or none of the API\'s, or Proxmox lost the connection on the way', () => {
    const unknown = [{ code: 'write_uncertain', status: 504, body: {} }, { code: 'network' }, { code: 'invalid_answer', status: 200 }, { code: null, status: 504 }, { code: null, status: 500 }, { code: null, status: 413 },
      { code: 'pve_refused', status: 502, body: { upstream_status: 596, detail: 'Connection timed out' } }]
    for (const e of unknown) {
      expect(outcomeUnknown(e), JSON.stringify(e)).toBe(true)
      const no = refusal(e)
      expect(no.why, JSON.stringify(e)).toContain('Whether the change was saved is not known.')
      expect(no.why).not.toMatch(/Nothing was/)
      expect(no.fix).toBe('Look at the values on the page before you try again.')
    }
    for (const code of ['lockout_guard', 'invalid', 'changed', 'in_use', 'locked', 'confirm_needed', 'audit_failed', 'rate_limited', 'pve_error', 'pve_unauthorized', 'cluster_unreachable', 'signed_out', 'pve_refused']) {
      expect(outcomeUnknown({ code, status: 500, body: { upstream_status: 500 } }), code).toBe(false)
    }
    expect(outcomeUnknown(new TypeError('invalid position of a rule'))).toBe(false) // stopped here: nothing was sent
  })
  it('a status from 500 on with an `error` that the API does not send: not known; with one that it sends: refused', () => {
    for (const status of [500, 502, 503, 504, 520]) for (const code of ['Gateway Timeout', 'Bad Gateway', 'timeout', 504, { code: 1 }, true]) {
      expect(outcomeUnknown({ code, status, body: { error: code } }), `${status} ${JSON.stringify(code)}`).toBe(true)
      expect(refusal({ code, status, body: { error: code } }).why).toBe(`What came back is not from overvisor-api (${status}). Whether the change was saved is not known.`)
    }
    for (const [status, code] of [[500, 'audit_failed'], [502, 'pve_error'], [502, 'pve_unauthorized'], [503, 'writes_not_configured'], [503, 'cluster_unreachable'], [503, 'cluster_misconfigured'], [503, 'identity_not_checked']]) expect(outcomeUnknown({ code, status, body: { error: code } }), code).toBe(false)
  })
  it('the API says that the outcome is not known, with the status it got when there was one', () => {
    const why = (body) => refusal({ code: 'write_uncertain', status: 504, body }).why
    expect(why({ upstream_status: 596 })).toBe('Proxmox answered 596. It was not sent again. Whether the change was saved is not known.')
    expect(why({})).toContain('no answer came back. It was not sent again.')
  })
  it('a token that Proxmox refuses: the read token at the check, the ops token at the write', () => {
    const e = { code: 'pve_unauthorized', status: 502, body: { upstream_status: 403 } }
    expect(refusal(e, true)).toMatchObject({ check: 'Read token', why: 'Proxmox refused Overvisor\'s read token (403). Nothing was sent.' })
    expect(refusal(e)).toMatchObject({ check: 'Ops token', why: 'Proxmox refused Overvisor\'s token (403). Nothing was saved.', fix: expect.stringContaining('VM.Config.Network') })
  })
  it('a container: not managed, with the reasons; or its config could not be read, and then neither is known', () => {
    const fix = 'Change this guest\'s firewall in Proxmox.'
    const known = { code: 'not_managed', body: { detail: 'Overvisor does not change container 312. The container is privileged.', blocks: [{ code: 'privileged' }] } }
    expect(refusal(known)).toEqual({ check: 'Container not managed by Overvisor', why: known.body.detail, fix })
    const unread = { code: 'not_managed', body: { detail: 'Overvisor cannot tell whether it may change container 312: its config could not be read.', blocks: [] } }
    expect(refusal(unread)).toEqual({ check: 'Container\'s config not read', why: unread.body.detail, fix: 'Try again in a moment, or change this guest\'s firewall in Proxmox.' })
    expect(refusal(unread, true).fix).toBe('Check again in a moment, or change this guest\'s firewall in Proxmox.')
  })
  it('every check of the lockout guard has a name', () => {
    for (const c of ['guard_not_set', 'console_guest', 'console_guest_unknown', 'console_guest_missing', 'cluster_not_whole', 'backend_unverified']) expect(checkName(c)).toMatch(/^Lockout guard: /)
  })
  it('only a field on the screen can show an error', () => {
    const icmp = ruleForm(row({ proto: 'icmp', dport: null, icmp_type: 'echo-request' }))
    expect(fieldsShown('rule_edit', icmp)).toContain('proto')
    expect(fieldsShown('rule_edit', { ...icmp, macro: 'SSH' })).not.toContain('proto')
    expect(fieldsShown('rule_edit', { ...icmp, type: 'group' })).not.toContain('proto')
    expect(fieldsShown('alias_add', { name: '', cidr: '', comment: '' })).toEqual(['name', 'cidr', 'comment'])
  })
  it('errors go to the field the form has for them', () => {
    expect(fieldErrors({ rename: 'a', action: 'b' }, { type: 'group' })).toEqual({ name: 'a', group: 'b' })
    expect(fieldErrors({ action: 'b' }, { type: 'in' })).toEqual({ action: 'b' })
    expect(fieldErrors(undefined, {})).toEqual({})
  })
  it('why the controls are off: every reason once; an answer that says nothing about it counts as no', () => {
    const no = { check: 'guard_not_set', reason: 'R', fix: 'F' }
    expect(blockedBy({ writable: true, write_blocked: null }, { allowed: true, reason: null })).toEqual([])
    expect(blockedBy({ writable: false, write_blocked: no }, { allowed: true, reason: null })).toEqual([{ reason: 'R', fix: 'F' }])
    expect(blockedBy({ writable: false, write_blocked: no }, { allowed: false, reason: 'Viewer' })).toHaveLength(2)
    expect(blockedBy({ writable: false, write_blocked: no }, { allowed: false, reason: 'R' })).toHaveLength(1)
    expect(blockedBy({ writable: true, write_blocked: null }, { allowed: false, reason: 'Viewer' })).toEqual([{ reason: 'Viewer', fix: null }])
    expect(blockedBy({}, { allowed: true, reason: null })).toHaveLength(1)
  })
})

describe('phase 1, the two points of the final review', () => {
  it('while the list of guests is old its row is unknown, and its name does not count anything', () => {
    const sound = healthy(lab)
    const at = (old) => levelRows(sound.firewall, sound.guests, undefined, false, old).at(-1)
    expect(at(null).name).toMatch(/^Guests \(\d+ of \d+ filtering\)$/)
    expect(at('older')).toMatchObject({ name: 'Guests (the list is old)', status: { tone: 'unknown' } })
    expect(dated({ tone: 'good', label: 'Filtering', why: [] }, 'the list of guests is old')).toMatchObject({ tone: 'unknown', why: ['the list of guests is old'] })
  })
  it('a use of a group whose `active` is null filters: not known', () => {
    expect(refFilters({ level: 'guest', vmid: 251, node: 'node1', active: null }, lab.firewall, lab.guests)).toBeNull()
  })
})
