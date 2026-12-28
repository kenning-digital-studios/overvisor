// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the dialogs of the cluster's own rules, `policy_in` and its firewall as a whole: what they send, what they say, and what cannot be made twice.
import { readFileSync } from 'node:fs'
import { describe, expect, it, vi } from 'vitest'
import { createFirewallWriter, createPveAdapter } from '../data/pve'
import { backOf, checkName, fieldsShown, outcomeUnknown, planOf, refusal, ruleBody, ruleFields, ruleForm, withObjects } from './fwforms'
import { clusterSite } from './fwsite'

const lab = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-shared.json', import.meta.url), 'utf8'))
const clone = (x) => JSON.parse(JSON.stringify(x))
const cluster = (change = () => {}) => { const x = clone(lab); change(x.firewall); return { ...withObjects(x.firewall, x.objects, { reason: 'R', fix: 'F' }), name: 'acme-lab' } }
const plan = (t, d = cluster(), edits) => planOf({ seen: d, ...t }, d, edits)
const D = lab.firewall.cluster.rules[0].digest
const O = lab.firewall.cluster.options.digest

describe('the cluster\'s rules', () => {
  const at = { cluster: true }
  it('a new one: in, out or group, and never an interface', () => {
    const p = plan({ op: 'rule_add', ...at }, cluster(), { proto: 'tcp', dport: '9090', source: 'dc/office', iface: 'vmbr0' })
    expect(p).toMatchObject({ op: 'cluster_rule_add', title: 'Add rule', submit: 'Add as rule 0', did: 'Add rule to the cluster', digest: D, at: {}, missing: null })
    expect(p.body.rule).toMatchObject({ type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '9090', source: 'dc/office', iface: null })
    expect(ruleFields({ ...ruleForm(null), type: 'group' }, 'cluster')).toEqual(['type', 'enable', 'group', 'comment'])
    expect(ruleFields(ruleForm(null), 'cluster')).not.toContain('iface')
    expect(ruleBody({ ...ruleForm(null), type: 'group', group: 'webservers' }, 'cluster')).toMatchObject({ type: 'group', action: 'webservers', iface: null, proto: null })
    expect(plan({ op: 'rule_add', ...at }, cluster(), { type: 'group' }).missing.field).toBe('group')
    expect(fieldsShown('rule_edit', ruleForm(null), 'cluster')).not.toContain('iface')
  })
  it('the same rule twice is refused before anything is asked', () => {
    const d = cluster()
    const first = d.cluster.rules[0]
    expect(plan({ op: 'rule_add', ...at }, d, { macro: first.macro, source: first.source, comment: first.comment }).missing.text).toBe('The same rule is rule 0 already: change a value.')
  })
  it('edit, move, turn off, delete', () => {
    expect(plan({ op: 'rule_edit', ...at, pos: 1 }, cluster(), { comment: 'Web' })).toMatchObject({ op: 'cluster_rule_edit', at: { pos: 1 }, did: 'Edit rule 1 of the cluster', changes: [{ key: 'comment', after: 'Web' }] })
    expect(plan({ op: 'rule_move', ...at, pos: 1, up: true })).toMatchObject({ op: 'cluster_rule_move', at: { pos: 1 }, body: { to: 0 } })
    expect(plan({ op: 'rule_toggle', ...at, pos: 1 })).toMatchObject({ op: 'cluster_rule_edit', body: { rule: { enable: false, source: 'dc/office' } } })
    expect(plan({ op: 'rule_delete', ...at, pos: 1 })).toMatchObject({ op: 'cluster_rule_delete', danger: true, body: {}, ownName: null })
  })
  it('a move that was saved is not made again, and a rule that is gone is named', () => {
    const seen = cluster()
    const after = cluster((f) => { const [a, b, ...rest] = f.cluster.rules; f.cluster.rules = [b, a, ...rest].map((r, pos) => ({ ...r, pos, digest: 'b'.repeat(40) })) })
    expect(planOf({ op: 'rule_move', ...at, pos: 1, up: true, seen }, after).missing.text).toBe('Nothing to change: the rule is at position 0 already.')
    expect(planOf({ op: 'rule_delete', ...at, pos: 1, seen }, cluster((f) => { f.cluster.rules.splice(1, 1) })).gone).toContain('changed or deleted')
    expect(planOf({ op: 'rule_add', ...at, seen }, cluster((f) => { f.cluster.rules = null })).gone).toContain('could not be read')
  })
})

describe('policy_in and the firewall as a whole', () => {
  it('one policy, or Proxmox\'s default', () => {
    expect(plan({ op: 'cluster_options' })).toMatchObject({ op: 'cluster_options', title: 'Change policy in', digest: O, form: { policy_in: 'DROP' }, missing: { text: 'Nothing changed yet.' } })
    expect(plan({ op: 'cluster_options' }, cluster(), { policy_in: 'REJECT' })).toMatchObject({ body: { policy_in: 'REJECT' }, changes: [{ label: 'Policy in', before: 'DROP', after: 'REJECT' }], did: 'Change policy in to REJECT' })
    expect(plan({ op: 'cluster_options' }, cluster(), { policy_in: '' })).toMatchObject({ body: { policy_in: null }, changes: [{ after: 'DROP (default)' }] })
    expect(plan({ op: 'cluster_options' }, cluster((f) => { f.cluster.options = null })).gone).toContain('could not be read')
  })
  it('on and off, with the cluster\'s name', () => {
    expect(plan({ op: 'enable', on: false })).toMatchObject({ op: 'enable', title: 'Turn off the firewall', submit: 'Turn off', danger: true, digest: O, body: { enable: false }, ownName: 'acme-lab', changes: [{ before: 'On', after: 'Off' }], missing: null })
    const off = cluster((f) => { f.cluster.enabled = false; f.cluster.options.values.enable = false })
    expect(plan({ op: 'enable', on: true }, off)).toMatchObject({ title: 'Turn on the firewall', submit: 'Turn on', body: { enable: true }, changes: [{ before: 'Off', after: 'On' }], missing: null })
    // it was saved and only its answer was lost
    expect(plan({ op: 'enable', on: false }, off).missing.text).toBe('The firewall is off already.')
    expect(plan({ op: 'enable', on: true }).missing.text).toBe('The firewall is on already.')
    expect(plan({ op: 'enable', on: false }, { ...cluster(), name: null }).missing.text).toBe('The cluster\'s name could not be read: reload the page.')
  })
  it('off is not refused by the page while it is not known whether it is on', () => {
    const off = { ...cluster((f) => { f.cluster.enabled = false }), unsure: true }
    expect(plan({ op: 'enable', on: false }, off)).toMatchObject({ missing: null, changes: [{ before: 'Not known', after: 'Off' }] })
    expect(plan({ op: 'enable', on: true }, { ...cluster(), unsure: true }).missing.text).toBe('The firewall is on already.')
  })
  it('how each change is taken back by hand when its answer was lost', () => {
    const at = { cluster: true }
    const back = (t, edits, d) => backOf(plan(t, d, edits))
    expect(back({ op: 'rule_add', ...at }, { proto: 'tcp', dport: '9090' })).toBe('if this rule is there, delete it: In ACCEPT tcp to anywhere port 9090')
    expect(back({ op: 'rule_delete', ...at, pos: 1 })).toBe('if this rule is gone, add it again as rule 1: In ACCEPT tcp from dc/office to anywhere port 8006, comment: Web interface')
    expect(back({ op: 'rule_edit', ...at, pos: 1 }, { dport: '8007' })).toBe('make rule 1 what it was: In ACCEPT tcp from dc/office to anywhere port 8006, comment: Web interface')
    expect(back({ op: 'rule_toggle', ...at, pos: 1 })).toContain('make rule 1 what it was: In ACCEPT')
    expect(back({ op: 'rule_move', ...at, pos: 1, up: true })).toContain('if this rule is at position 0, move it back to position 1: In ACCEPT')
    expect(back({ op: 'cluster_options' }, { policy_in: 'REJECT' })).toBe('set Input Policy to DROP in the options')
    expect(back({ op: 'enable', on: false })).toBe('set Firewall to No in the options')
    expect(back({ op: 'rule_delete', group: 'webservers', pos: 0 })).toMatch(/^Security Group, webservers: if this rule is gone, add it again as rule 0: /)
    expect(back({ op: 'alias_edit', name: 'office' }, { cidr: '10.20.8.0/24' })).toMatch(/^make the alias office what it was: Address 10\.20\./)
    expect(back({ op: 'alias_delete', name: 'office' })).toMatch(/^if it is gone, add the alias office again: 10\.20\./)
    expect(back({ op: 'ipset_add' }, { name: 'new' })).toBe('if it is there, delete the IP set new')
    expect(back({ op: 'group_delete', group: 'webservers' })).toBe('if it is gone, add the security group webservers again')
    expect(back({ op: 'entry_add', name: 'management' }, { cidr: '10.20.7.0/24' })).toBe('if it is there, delete the entry 10.20.7.0/24 of the IP set management')
    const [e] = cluster().ipsets.find((s) => s.name === 'management').entries
    expect(back({ op: 'entry_delete', name: 'management', cidr: e.cidr })).toBe(`if it is gone, add the entry ${e.cidr} of the IP set management again`)
    expect(back({ op: 'entry_edit', name: 'management', cidr: e.cidr }, { nomatch: true })).toContain(`make the entry ${e.cidr} of the IP set management what it was: Match `)
  })
  it('the titles', () => {
    const site = clusterSite('acme-lab')
    const t = { op: 'rule_add', cluster: true }
    expect(site.title(plan(t), t)).toBe('Add rule: cluster acme-lab')
    expect(site.title(plan({ op: 'enable', on: true }), { op: 'enable' })).toBe('Turn on the firewall: cluster acme-lab')
  })
})

describe('what is asked and sent', () => {
  it('goes to the routes of the contract', async () => {
    const sent = []
    const w = createFirewallWriter({ base: '/api', fetch: vi.fn(async (path, o) => { sent.push([o.method, path, JSON.parse(o.body)]); return new Response('{"ok":true}') }) })
    const body = { digest: D }
    await w.cluster.change('cluster_rule_add', {}, body)
    await w.cluster.change('cluster_rule_edit', { pos: 3 }, body)
    await w.cluster.change('cluster_rule_move', { pos: 0 }, body)
    await w.cluster.change('cluster_rule_delete', { pos: 3 }, body)
    await w.cluster.change('cluster_options', {}, body)
    await w.cluster.change('enable', {}, body)
    await w.cluster.check('cluster_rule_move', { pos: 0 }, { ...body, to: 1 })
    expect(sent.map(([m, p]) => `${m} ${p}`)).toEqual(['POST /api/firewall/rules', 'PUT /api/firewall/rules/3', 'POST /api/firewall/rules/0/move', 'DELETE /api/firewall/rules/3', 'PUT /api/firewall/options', 'POST /api/firewall/enable', 'POST /api/firewall/check'])
    expect(sent.at(-1)[2]).toEqual({ op: 'cluster_rule_move', pos: 0, digest: D, to: 1 })
  })
  it('the two reads: an answer without its data was not read', async () => {
    const get = (data) => createPveAdapter({ base: '/api', quiet: true, fetch: async (p) => new Response(JSON.stringify({ data: data[p], fetched_at: 5 })) })
    expect(await get({ '/api/firewall/doors': { live: [], on: [] } }).getFirewallDoors()).toMatchObject({ live: [], at: 5 })
    expect(await get({ '/api/firewall/watch': { watch: null } }).getFirewallWatch()).toMatchObject({ watch: null, at: 5 })
    await expect(get({ '/api/firewall/doors': {} }).getFirewallDoors()).rejects.toThrow()
    await expect(get({ '/api/firewall/watch': {} }).getFirewallWatch()).rejects.toThrow()
  })
})

describe('refusals', () => {
  const no = (status, body) => Object.assign(new Error(body.detail), { status, code: body.error, body })
  it('the checks have names', () => {
    for (const c of ['console', 'admin_web', 'admin_ssh', 'peers_web', 'peers_ssh', 'corosync', 'outbound', 'overvisor_guest', 'endpoint_silent', 'ha_moving']) expect(checkName(c), c).toMatch(/^Lockout guard: /)
    expect(checkName('admin_ssh')).toBe('Lockout guard: admins to SSH')
  })
  it('busy: the network of a node was applied and is waited for', () => {
    const e = no(409, { error: 'busy', detail: 'The network of node3 is being applied. Wait until it is known that node3 still answers.' })
    expect(outcomeUnknown(e)).toBe(false)
    expect(refusal(e, false, 'cluster')).toEqual({ check: 'Network of a node', why: 'The network of node3 is being applied. Wait until it is known that node3 still answers.', fix: 'Wait until that node answers again. The cluster\'s firewall can still be turned off.' })
  })
  it('nothing was saved after watch_running and state_failed: they are no unknown outcome', () => {
    const running = no(409, { error: 'watch_running', detail: 'Overvisor is still checking the change before this one (a new rule 0 of the cluster). Wait until it has ended, or turn the cluster\'s firewall off.' })
    const state = no(500, { error: 'state_failed', detail: 'The way back could not be written down, so nothing was sent to Proxmox.' })
    expect([outcomeUnknown(running), outcomeUnknown(state)]).toEqual([false, false])
    expect(refusal(running, false, 'cluster')).toMatchObject({ check: 'Check of the last change', why: expect.stringContaining('still checking') })
    expect(refusal(state, false, 'cluster')).toMatchObject({ check: 'Way back', fix: 'Check the disk space and the rights of the API\'s state directory.' })
  })
  it('an object that rules of the cluster and of a node name', () => {
    const e = no(409, { error: 'in_use', detail: 'This alias is still used by rule 1 of the cluster, rule 0 of node1', used_by: [{ level: 'cluster', rule: 1 }, { level: 'node', node: 'node1', rule: 0 }] })
    expect(refusal(e, true, 'cluster').why).toBe('It is used by rule 1 of the cluster; rule 0 of node1.')
  })
})
