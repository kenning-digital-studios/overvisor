// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the words for every reason, the Levels rows, the filter, and: what was not read is never "off", empty or "not used".
// The two answers in fixtures/clu-01-synthetic/ are what scripts/fixtures/firewall.py prints; the first test fails when they are stale.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  aliasStatus, answersDisagree, anyRule, blacklistStatus, blocking, blocksOn, clusterRuleStatus, clusterStatus, errorText, filterRows, groupErrors, groupRuleStatus, guestCounts, guestRuleStatus, guestStatus, isInactive, levelRows,
  mergeErrors, nodeRuleStatus, nodeStatus, olderText, option, optionRows, partText, partWhy, refFilters, ruleCount, ruleOn, serviceDown, sortGuests, usedByNote, usedByPartial,
} from './firewall'
import { buildIndex, searchIndex } from '../components/CommandPalette'
import { createPveAdapter } from '../data/pve'
import { cp } from './cluster'
import { healthy } from './fwhealthy.test-util'

const root = fileURLToPath(new URL('../..', import.meta.url))
const text = (lab) => readFileSync(`${root}fixtures/clu-01-synthetic/firewall-${lab}.json`, 'utf8')
const load = (lab) => JSON.parse(text(lab))
const rule = (over = {}) => ({ pos: 0, type: 'in', action: 'ACCEPT', enable: true, iface: null, errors: null, active: false, why: [], ...over })
const err = (scope, node = null, vmid = null, error = 'timeout') => ({ scope, node, vmid, error })
const N = (node, over = {}) => ({ node, online: true, host_enabled: true, backend: 'iptables', services: { pve_firewall: 'running', proxmox_firewall: 'running' }, state: 'active', rules: [], ...over })
const node3 = N('node3', { services: { pve_firewall: 'dead', proxmox_firewall: 'running' } })

describe('the demonstration answers', () => {
  it.each(['acme-lab', 'lab2', 'held'])('firewall-%s.json is what the script prints: python3 scripts/fixtures/firewall.py writes it', (lab) => {
    expect(text(lab)).toBe(execFileSync('python3', [`${root}scripts/fixtures/firewall.py`, lab], { encoding: 'utf8' }))
  })
})

describe('a rule that does not filter says why', () => {
  const guest = { node: 'node3', vmid: 205, nics: [{ key: 'net0', firewall: false }], verified: true, backend: 'iptables', errors: [] }
  it.each([
    ['rule_off', {}, 'the rule is switched off', 'none'],
    ['rule_error', { errors: { source: 'no such alias' } }, 'Proxmox reports an error: source: no such alias', 'bad'],
    ['cluster_off', {}, 'the cluster firewall is off', 'warn'],
    ['guest_off', {}, 'guest firewall is off', 'warn'],
    ['nic_off', {}, 'no NIC of this guest has the firewall flag', 'warn'],
    ['needs_nftables', {}, 'needs the nftables firewall on node3', 'warn'],
    ['service_down', {}, 'the service pve-firewall on node3 is not running', 'bad'],
    ['group_missing', { type: 'group', action: 'web' }, 'there is no security group named web', 'warn'],
  ])('at a guest: %s', (code, over, words, tone) => {
    expect(guestRuleStatus(rule({ why: [code], ...over }), guest)).toEqual({ tone, label: 'Not active', why: [words] })
  })
  it('at a guest: a rule for one NIC names that NIC', () => {
    const g = { ...guest, nics: [{ key: 'net0', firewall: true }, { key: 'net1', firewall: false }] }
    expect(guestRuleStatus(rule({ why: ['nic_off'], iface: 'net1' }), g).why).toEqual(['net1 does not have the firewall flag'])
    expect(guestRuleStatus(rule({ why: ['nic_off'], iface: 'net7' }), g).why).toEqual(['this guest has no NIC net7'])
  })
  it('at a node: its own switch, the backend, the service with Proxmox\'s word', () => {
    expect(nodeRuleStatus(rule({ why: ['node_off', 'needs_nftables', 'service_down'] }), node3, [])).toEqual({ tone: 'bad', label: 'Not active',
      why: ['the firewall of node3 is off', 'needs the nftables firewall on node3', 'the service pve-firewall on node3 is not running (Proxmox says: dead)'] })
  })
  it('in a group: unused, or used only by rules that are themselves off (revision 4)', () => {
    const d = { cluster: { rules: [] }, nodes: [N('node1')], errors: [] }
    const r = rule({ why: ['group_unused'] })
    expect(groupRuleStatus(r, { used_by: [], used_by_partial: false }, d).why).toEqual(['group not used by any rule'])
    const used = { used_by: [{ level: 'node', node: 'node1', vmid: null, pos: 0, active: false }], used_by_partial: false }
    expect(groupRuleStatus(rule({ why: ['group_refs_off'] }), used, d)).toEqual({ tone: 'warn', label: 'Not active', why: ['no active rule uses this group'] })
    for (const c of ['group_refs_off', 'node_off', 'guest_off', 'nic_off', 'service_down', 'cluster_off', 'rule_off', 'group_missing']) expect(groupRuleStatus(rule({ why: [c] }), used, d).why[0]).not.toBe(c)
    expect(groupRuleStatus(rule({ why: ['needs_nftables'] }), used, d).why).toEqual(['needs the nftables firewall on node1'])
  })
  it('active on nftables at a guest is not called verified', () => {
    expect(guestRuleStatus(rule({ active: true }), guest).label).toBe('Active')
    expect(guestRuleStatus(rule({ active: true }), { ...guest, verified: false }).label).toBe('Active, not verified')
    const d = { cluster: { rules: [] }, nodes: [N('node2', { backend: 'nftables' })], errors: [] }
    expect(groupRuleStatus(rule({ active: true }), { used_by: [{ level: 'guest', node: 'node2', vmid: 227, pos: 0, active: true }] }, d).label).toBe('Active, not verified')
  })
})

describe('a cluster rule filters per node', () => {
  const nodes = [N('node1'), N('node2', { backend: 'nftables' }), node3]
  const at = (...why) => nodes.map((n, i) => ({ node: n.node, active: !why[i].length, why: why[i] }))
  it('everywhere, on some nodes with the reasons of the others, nowhere', () => {
    expect(clusterRuleStatus(rule({ active: true, applies: at([], [], []) }), nodes, []).label).toBe('Active')
    expect(clusterRuleStatus(rule({ active: true, applies: at(['needs_nftables'], [], ['needs_nftables', 'service_down']) }), nodes, [])).toEqual({
      tone: 'warn', label: 'Active on 1 of 3 nodes', why: ['needs the nftables firewall on node1 and node3', 'the service pve-firewall on node3 is not running (Proxmox says: dead)'] })
    expect(clusterRuleStatus(rule({ why: ['node_off'], applies: at(['node_off'], ['node_off'], ['node_off']) }), nodes, [])).toMatchObject({
      label: 'Not active', why: ['the firewall of node1, node2 and node3 is off'] })
  })
  it('a node that was not read is named as unknown', () => {
    const s = clusterRuleStatus(rule({ active: true, applies: at([], [], ['unknown']) }), nodes, [err('node.options', 'node3')])
    expect(s.label).toBe('Active on 2 of 3 nodes')
    expect(s.why).toEqual(['unknown on node3: could not be read: the firewall options of node3 (no answer in time)'])
    expect(clusterRuleStatus(rule({ why: ['unknown'], applies: at(['node_off'], ['unknown'], ['node_off']) }), nodes, []).label).toBe('Unknown')
  })
  it('the nodes could not be read: applies null (revision 3) and [] (revision 2) are both unknown', () => {
    for (const applies of [null, []]) {
      expect(clusterRuleStatus(rule({ why: ['unknown'], applies }), null, [err('nodes')])).toEqual({ tone: 'unknown', label: 'Unknown', why: ['could not be read: the list of nodes (no answer in time)'] })
      expect(clusterRuleStatus(rule({ enable: false, why: ['rule_off'], applies }), null, [err('nodes')]).label).toBe('Not active')
    }
  })
})

describe('what could not be read', () => {
  it('names the part and the reason, for every scope of the API', () => {
    const scopes = ['nodes', 'guests', 'cluster.rules', 'cluster.groups', 'cluster.groups/web', 'cluster.aliases', 'cluster.ipsets', 'cluster.ipsets/m', 'cluster.vnets', 'cluster.vnets/web', 'node', 'node.options', 'node.rules',
      'node.services/pve-firewall', 'guest', 'guest.config', 'guest.options', 'guest.rules', 'guest.aliases', 'guest.ipsets', 'guest.ipsets/x']
    for (const s of scopes) expect(partText(s), s).not.toBe(s)
    expect(errorText(err('guest.rules', 'node1', 291, 'not_permitted'), () => 'license1')).toBe('the rules of license1 (Proxmox does not permit it)')
    expect(errorText(err('node', 'node4', null, 'unreachable'))).toBe('everything of node4 (the node is offline)')
    expect(partWhy([err('cluster.ipsets/m')], 'cluster.ipsets/m')).toContain('the entries of IP set m')
    // only what this part depends on: an offline node or a guest is no reason for the aliases
    const errors = [err('node', 'node4', null, 'unreachable'), err('guest', 'node4', 9, 'unreachable'), err('cluster.aliases')]
    expect(partWhy(errors, 'cluster.aliases')).toBe('could not be read: the aliases (no answer in time)')
    expect(partWhy(errors, 'node.rules', 'node4')).toBe('could not be read: everything of node4 (the node is offline)')
    expect(partWhy(errors, 'guest.rules', null, 9)).toBe('could not be read: everything of guest 9 (its node is offline)')
  })
  it('the same row of two answers counts once, the same part of many guests is one line', () => {
    const errors = mergeErrors([err('guest.rules', 'node1', 1), err('guest.rules', 'node1', 2)], [err('guest.rules', 'node1', 2)], undefined)
    expect(errors).toHaveLength(2)
    expect(groupErrors(errors)).toMatchObject([{ kind: 'guest', part: 'the rules', of: [1, 2] }])
  })
  it('is unknown at every level, never off', () => {
    const errors = [err('node', 'node4', null, 'unreachable'), err('guest.options', 'node1', 291, 'not_permitted')]
    expect(nodeStatus(N('node4', { online: false, host_enabled: null, backend: null, services: null, state: 'unknown', rules: null }), errors)).toMatchObject({ tone: 'unknown', label: 'Unknown' })
    expect(guestStatus({ vmid: 291, node: 'node1', state: 'unknown', enabled: null, nics: null, rules: null, verified: false }, { clusterEnabled: true, errors })).toEqual({
      tone: 'unknown', label: 'Unknown', why: ['could not be read: the firewall options of guest 291 (Proxmox does not permit it)'] })
    expect(guestRuleStatus(rule({ why: ['unknown'] }), { node: 'node1', vmid: 291, nics: null, verified: true, backend: 'iptables', errors }).label).toBe('Unknown')
    expect(nodeRuleStatus(rule({ why: ['unknown'] }), N('node4'), errors).label).toBe('Unknown')
    expect(guestRuleStatus(rule({ type: 'forward', why: ['unknown'] }), { node: 'node2', vmid: 1, nics: [], verified: true, backend: 'nftables', errors: [] }).why[0]).toContain('was not checked')
  })
  it('a rule whose `enable` Proxmox did not send is neither on nor off', () => {
    expect(ruleOn(rule())).toBe(true)
    expect(ruleOn(rule({ enable: false, why: ['rule_off'] }))).toBe(false)
    expect(ruleOn(rule({ enable: false, why: ['unknown'] }))).toBeNull()
  })
  it('an option: set, default, a default nobody verified, a value that makes no sense', () => {
    const o = { values: { policy_in: 'DROP', policy_out: 'ACCEPT', dhcp: null, ndp: null }, set: ['policy_in', 'ndp'] }
    expect(option(o, 'policy_in')).toEqual({ text: 'DROP', set: true, known: true })
    expect(option(o, 'policy_out').set).toBe(false)
    expect(option(o, 'dhcp').text).toBe('Default (not known)')
    expect(option(null, 'policy_in')).toBeNull()
    expect(optionRows(o)).toMatchObject({ rows: [{ key: 'policy_in' }, { key: 'policy_out' }, { key: 'ndp', text: 'Set to a value that makes no sense' }], rest: ['Allow DHCP'] })
  })
})

describe('who uses a group', () => {
  const read = { cluster: { rules: [] }, nodes: [N('node1')], errors: [] }
  it('used_by_partial true: never "not used"', () => {
    const d = { ...read, errors: [err('guest.rules', 'node1', 291)] }
    const g = { used_by: [], used_by_partial: true }
    expect(usedByNote(g, d)).toMatch(/^Not known: could not be read: the rules of guest 291/)
    expect(groupRuleStatus(rule({ why: ['unknown'] }), g, d)).toMatchObject({ label: 'Unknown', why: [expect.stringContaining('not known whether a rule uses this group')] })
    expect(usedByNote({ used_by: [{}], used_by_partial: true }, d)).toMatch(/^There may be more/)
  })
  it('false, and missing (revision 2) with everything read: complete', () => {
    expect(usedByPartial({ used_by: [], used_by_partial: false }, read)).toBe(false)
    expect(usedByPartial({ used_by: [] }, read)).toBe(false)
    expect(usedByNote({ used_by: [] }, read)).toBeNull()
  })
  it('missing, but the same answer shows a rule list that was not read: not complete', () => {
    for (const d of [{ ...read, nodes: null }, { ...read, cluster: { rules: null } }, { ...read, nodes: [N('node1', { rules: null })] }, { ...read, errors: [err('guest.rules', 'node1', 5)] }, { ...read, errors: [err('guests')] }]) {
      expect(usedByPartial({ used_by: [] }, d)).toBe(true)
    }
    expect(usedByPartial({ used_by: [] }, { ...read, errors: [err('guest.options', 'node1', 5)] })).toBe(false)
  })
})

describe('what keeps a node from loading any change', () => {
  const port = 'has the port 08080, which iptables refuses: it reads a number with a 0 in front as octal, and that has no 8 or 9'
  const fault = (over) => ({ level: 'cluster', name: null, kind: 'rule', pos: 0, ipset: null, of: null, reason: port, ...over })
  const stuck = (node, ...faults) => N(node, { state: 'unknown', state_detail: 'x', faults })
  const unknown = rule({ why: ['unknown'], applies: [{ node: 'node1', active: false, why: ['unknown'] }] })
  it('a rule, at each level, is red and names the node and the reason', () => {
    const says = { tone: 'bad', label: 'Blocks every change on node1', blocks: true, why: [`it ${port}`] }
    const [n, group, own, guest] = [stuck('node1', fault()), stuck('node1', fault({ level: 'group', name: 'web' })), stuck('node1', fault({ level: 'node', name: 'node1' })), [fault({ level: 'guest', name: 251 })]]
    expect(clusterRuleStatus(unknown, [n], [])).toEqual(says)
    expect(nodeRuleStatus(unknown, n, [], unknown.applies[0])).toEqual(says)
    expect(nodeRuleStatus(unknown, own, [])).toEqual(says)
    expect(groupRuleStatus(unknown, { group: 'web', used_by: [] }, { nodes: [group], cluster: { rules: [] } })).toEqual(says)
    expect(guestRuleStatus(unknown, { node: 'node1', vmid: 251, nics: [], verified: true, backend: 'iptables', errors: [], fault: 'x', faults: guest })).toEqual(says)
    // the same position somewhere else is another rule
    expect(clusterRuleStatus(unknown, [own], []).label).toBe('Unknown')
    expect(nodeRuleStatus(unknown, n, []).label).toBe('Unknown')
    expect(groupRuleStatus(unknown, { group: 'db', used_by: [] }, { nodes: [group], cluster: { rules: [] }, errors: [] }).label).toBe('Unknown')
    expect(guestRuleStatus(unknown, { node: 'node1', vmid: 252, nics: [], verified: true, backend: 'iptables', errors: [], fault: 'x', faults: guest }).label).toBe('Unknown')
  })
  it('two nodes by name, more by their number', () => {
    const all = ['node1', 'node2', 'node3'].map((n) => stuck(n, fault()))
    expect(clusterRuleStatus(unknown, all.slice(0, 2), []).label).toBe('Blocks every change on node1 and node2')
    expect(clusterRuleStatus(unknown, all, [])).toMatchObject({ label: 'Blocks every change on 3 nodes', why: [`it ${port}`, 'on node1, node2 and node3'] })
  })
  it('what Proxmox says about an error stays, once, and so does another reason', () => {
    const r = rule({ errors: { source: 'no such alias' }, why: ['rule_off', 'rule_error'] })
    const n = stuck('node2', fault({ level: 'node', name: 'node2', reason: 'has an error (source: no such alias)' }))
    expect(nodeRuleStatus(r, n, []).why).toEqual(['Proxmox reports an error: source: no such alias', 'the rule is switched off'])
    const gone = rule({ type: 'group', action: 'web', why: ['group_missing'] })
    const m = stuck('node2', fault({ level: 'node', name: 'node2', reason: 'names the security group web, which does not exist' }))
    expect(nodeRuleStatus(gone, m, []).why).toEqual(['it names the security group web, which does not exist'])
  })
  it('the filter shows it: it is never loaded itself', () => {
    const rows = [clusterRuleStatus(unknown, [stuck('node1', fault())], []), { tone: 'unknown', label: 'Unknown', why: [] }].map((status) => ({ status }))
    expect(filterRows(rows, true)).toEqual({ shown: [rows[0]], inactive: 1, hiddenUnknown: 1 })
    expect(isInactive({ tone: 'good', label: 'Active', why: [] })).toBe(false)
  })
  it('an entry of an IP set and the alias local_network', () => {
    const entry = [stuck('node2', fault({ kind: 'entry', pos: null, ipset: 'management', of: 'dc/x' }))]
    expect(blocking(null, blocksOn(entry, (f) => f.ipset === 'management'), { errors: { cidr: 'no such alias' } })).toMatchObject({ label: 'Blocks every change on node2', why: ['Proxmox reports an error: cidr: no such alias'] })
    const alias = [stuck('node1', fault({ kind: 'alias', pos: null, of: 'local_network', reason: 'is 0.0.0.0/0' }))]
    expect(aliasStatus(alias, 'local_network')).toMatchObject({ tone: 'bad', why: ['it is 0.0.0.0/0'] })
    expect(aliasStatus(alias, 'office')).toBe(null)
    expect(aliasStatus(null, 'local_network')).toBe(null)
  })
  it('the blacklist has no effect on nftables', () => {
    const nft = (n) => N(n, { backend: 'nftables' })
    expect(blacklistStatus([N('node1'), nft('node3')], 'blacklist')).toEqual({ tone: 'warn', label: 'Has no effect on node3', why: ['its nftables firewall does not use it'] })
    expect(blacklistStatus([nft('node1'), nft('node2'), nft('node3')], 'blacklist')).toMatchObject({ label: 'Has no effect on 3 nodes', why: ['on node1, node2 and node3: their nftables firewalls do not use it'] })
    for (const [nodes, name] of [[[N('node1')], 'blacklist'], [[nft('node3')], 'printers'], [null, 'blacklist']]) expect(blacklistStatus(nodes, name)).toBe(null)
  })
  it('the generated example', () => {
    const { firewall: d, guests: g } = load('held')
    const rows = levelRows(d, g)
    expect(rows.slice(1, 6).map((r) => r.status.label)).toEqual(['Not up to date', 'Filtering', 'Not up to date', 'Filtering', 'Not up to date'])
    expect(rows[0].status).toMatchObject({ label: 'Filtering on 2 of 5 nodes', why: ['node1, node3 and node5 are not up to date'] })
    const web = d.groups.find((x) => x.group === 'webservers')
    expect(web.rules.map((r) => groupRuleStatus(r, web, d).label)).toEqual(['Unknown', 'Unknown', 'Blocks every change on node1 and node5'])
    expect(groupRuleStatus(web.rules[0], web, d).why).toEqual(['the firewall of node1 and node5 cannot apply their files'])
  })
})

describe('levels', () => {
  const brief = (rows) => rows.map((r) => [r.name, r.configured, r.status.label, r.backend, r.rules && `${r.rules.on}/${r.rules.total}`])
  it('acme-lab: node2 cannot apply its files, so nobody knows what it and its guests filter', () => {
    const { firewall: d, guests: g } = load('acme-lab')
    const rows = levelRows(d, g)
    expect(brief(rows).filter((_, i) => [0, 2, 6].includes(i))).toEqual([
      ['Cluster', 'On', 'Filtering on 3 of 5 nodes', 'per node', '4/5'], ['node2', 'On', 'Not up to date', 'nftables', '0/0'],
      ['Guests (5 of 27 filtering, 1 unknown)', '7 of 27 on', '5 of 27 filtering, 1 unknown', 'per node', '11/13']])
    const fault = expect.stringMatching(/^this node's firewall cannot apply its files: rule 4 of the cluster has an error/)
    expect(rows[2].status).toEqual({ tone: 'bad', label: 'Not up to date', why: [fault] })
    expect(rows[0].status.why).toContain('node2 is not up to date')
    const [forward] = d.cluster.rules.filter((r) => r.type === 'forward')
    const says = { tone: 'unknown', label: 'Unknown', why: ['the firewall of node2 cannot apply its files'] }
    expect(clusterRuleStatus(forward, d.nodes, [])).toMatchObject({ tone: 'unknown', why: [expect.stringContaining('needs the nftables'), expect.any(String), ...says.why] })
    expect(nodeRuleStatus(forward, d.nodes[1], [], forward.applies.find((a) => a.node === 'node2'))).toEqual(says)
    expect(guestRuleStatus(rule({ why: ['unknown'] }), { node: 'node2', vmid: 227, nics: [], verified: false, backend: 'nftables', errors: [], fault: 'x' })).toEqual(says)
    expect(nodeRuleStatus(rule({ enable: null, why: ['unknown'] }), d.nodes[1], []).why[0]).toContain('makes no sense')
    expect(rows[6].status.why).toEqual(['unknown of 1 guest on node2, whose firewall cannot apply its files'])
    expect(guestStatus(g.guests.find((x) => x.vmid === 227), { clusterEnabled: true, errors: [] })).toEqual({ tone: 'unknown', label: 'Unknown', why: [fault] })
  })
  it('acme-lab with a sound node2', () => {
    const { firewall: d, guests: g } = healthy(load('acme-lab'))
    const rows = levelRows(d, g)
    expect(brief(rows)).toEqual([
      ['Cluster', 'On', 'Filtering on 4 of 5 nodes', 'per node', '4/5'], ['node1', 'On', 'Filtering', 'iptables', '1/1'], ['node2', 'On', 'Filtering', 'nftables', '0/0'],
      ['node3', 'On', 'Filtering', 'iptables', '1/1'], ['node4', 'On', 'Filtering', 'iptables', '0/0'], ['node5', 'Off', 'Not filtering', 'iptables', '1/1'],
      ['Guests (6 of 27 filtering)', '7 of 27 on', '6 of 27 filtering', 'per node', '11/13'],
    ])
    expect(rows[0].policyIn).toEqual({ text: 'DROP', set: true, known: true })
    expect(guestCounts(g.guests)).toEqual({ total: 27, filtering: 6, waiting: 0, unverified: 1, unknown: 0, templates: 3 })
  })
  it('lab2: off with rules, nothing filters', () => {
    const { firewall: d, guests: g } = load('lab2')
    expect(levelRows(d, g).map((r) => r.status.label)).toEqual(['Not filtering', 'Not filtering', 'Not filtering', '0 of 4 filtering'])
    expect(anyRule(d, g)).toBe(true)
    expect(anyRule({ cluster: { rules: null }, nodes: null, groups: [] }, { guests: [] })).toBe(false)
  })
  it('nodes and guests that were not read are rows that say unknown', () => {
    const { firewall } = load('acme-lab')
    const d = { ...firewall, nodes: null, cluster: { ...firewall.cluster, rules: null }, errors: [err('nodes'), err('guests')] }
    const rows = levelRows(d, { guests: null, errors: [err('guests')] })
    expect(brief(rows)).toEqual([['Cluster', 'On', 'Unknown', 'per node', null], ['Nodes', 'Unknown', 'Unknown', 'Unknown', null], ['Guests', 'Unknown', 'Unknown', 'per node', null]])
    expect(levelRows(d, null).at(-1).status.why).toEqual(['still being read'])
  })
  it('one guest that was not read is counted as such', () => {
    const { firewall: d, guests: g } = healthy(load('acme-lab'))
    const guests = g.guests.map((x) => (x.vmid === 291 ? { ...x, enabled: null, nics: null, rules: null, rules_on: null, state: 'unknown' } : x))
    const row = levelRows(d, { guests, errors: [] }).at(-1)
    expect(row).toMatchObject({ configured: '7 of 27 on, 1 unknown', rulesNote: '1 guest not read' })
    expect(row.status.why).toContain('1 guest could not be read')
    expect(sortGuests(guests).slice(0, 3).map((x) => x.name)).toEqual(['db1', 'helpdesk1', 'license1'])
    expect(sortGuests(guests).at(-1).template).toBe(true)
  })
  it('the cluster with a stopped service on its only node, and with an unread one', () => {
    const d = (n) => ({ cluster: { enabled: true, rules: [] }, nodes: [n], errors: [] })
    expect(clusterStatus(d({ ...node3, state: 'service_down' }))).toMatchObject({ label: 'Not filtering', why: [expect.stringContaining('pve-firewall on node3')] })
    expect(clusterStatus(d(N('node1', { state: 'unknown' }))).label).toBe('Unknown')
  })
})

describe('N1: a list of guests that did not refresh', () => {
  const { firewall, guests } = healthy(load('acme-lab'))
  const row = (note, g = guests, d = firewall) => levelRows(d, g, undefined, false, note).at(-1)
  it('the words: only while the last refresh failed or the answer is stale, with the time', () => {
    expect(olderText({ data: { stale: false }, lastError: null }, 'T')).toBeNull()
    expect(olderText({ data: undefined, lastError: new Error('x') }, 'T')).toBeNull()
    expect(olderText({ data: { stale: false }, lastError: new Error('gone') }, 'T')).toBe('The last refresh failed (gone). This is the state of T.')
    expect(olderText({ data: { stale: true }, lastError: null }, 'T')).toBe('Proxmox did not answer the last time. This is the state of T.')
    expect(olderText({ data: { stale: true }, lastError: null }, null)).toContain('an older state')
  })
  it('the row keeps its numbers, says that they are old, and is not green', () => {
    expect(row(null).status).toMatchObject({ tone: 'good', label: '6 of 27 filtering' })
    expect(row('old').status).toMatchObject({ tone: 'unknown', label: '6 of 27 filtering' })
    expect(row('old').status.why).toEqual(['old', ...row(null).status.why])
  })
  it('nor is it a certain "none filters", and the other reasons to be unknown keep the notice', () => {
    const off = { ...guests, guests: guests.guests.map((g) => ({ ...g, state: 'off' })) }
    expect(row(null, off).status.tone).toBe('none')
    expect(row('old', off).status).toMatchObject({ tone: 'unknown', why: ['old'] })
    expect(row('old', { guests: null, errors: [err('guests')] }).status.why).toEqual(['old', 'could not be read: the list of guests (no answer in time)'])
    const switched = row('old', guests, { ...firewall, cluster: { ...firewall.cluster, enabled: false } }).status
    expect(switched).toMatchObject({ tone: 'unknown', label: 'Unknown' })
    expect(switched.why).toHaveLength(2)
  })
})

describe('a guest', () => {
  const g = (over = {}) => ({ vmid: 1, node: 'node3', status: 'running', enabled: true, nics: [{ key: 'net0', firewall: true }], rules: 1, rules_on: 1, state: 'active', verified: true, ...over })
  const of = (over, ctx = {}) => guestStatus(g(over), { clusterEnabled: true, errors: [], node: node3, ...ctx })
  it('filters, on some NICs, without a rule, not verified, or only when it runs', () => {
    expect(of({})).toEqual({ tone: 'good', label: 'Filtering', why: [] })
    expect(of({ nics: [{ key: 'net0', firewall: true }, { key: 'net1', firewall: false }] })).toMatchObject({ tone: 'warn', label: 'Filtering on 1 of 2 NICs', why: ['not on net1: no firewall flag'] })
    expect(of({ rules_on: 0 }).why).toEqual(['none of its rules is on: only its policies apply'])
    expect(of({ rules: [], rules_on: undefined }).why).toEqual(['it has no rules: only its policies apply'])
    expect(of({ verified: false }).label).toBe('Filtering, not verified')
    expect(of({ status: 'stopped' }).label).toBe('Filters when it runs')
  })
  it('does not filter: every certain reason, not only the first', () => {
    const bare = { nics: [{ key: 'net0', firewall: false }] }
    expect(of({ ...bare, enabled: false, state: 'cluster_off' }, { clusterEnabled: false }).why).toEqual(['the cluster firewall is off', 'guest firewall is off', 'no NIC of this guest has the firewall flag'])
    expect(of({ ...bare, state: 'nic_off' })).toMatchObject({ tone: 'warn', label: 'Not filtering' })
    expect(of({ ...bare, enabled: false, state: 'off', rules: 0 }).tone).toBe('none')
    expect(of({ state: 'service_down' })).toMatchObject({ tone: 'bad', why: [expect.stringContaining('dead')] })
  })
})

describe('revision 4', () => {
  const node1 = N('node1', { rules: [rule({ type: 'group', action: 'web', why: ['node_off'] }), rule({ pos: 1, type: 'group', action: 'web', why: ['unknown'] })] })
  const d = { cluster: { enabled: true, rules: [rule({ type: 'group', action: 'web', why: ['rule_off'] }), rule({ pos: 1, type: 'group', action: 'web', why: ['unknown'] })] }, nodes: [node1], errors: [] }
  const ref = (level, over = {}) => ({ level, node: null, vmid: null, vnet: null, pos: 0, active: false, ...over })
  const row = (over = {}) => ({ vmid: 5, node: 'node1', state: 'active', rules: 1, rules_on: 0, ...over })
  const at5 = ref('guest', { node: 'node1', vmid: 5 })

  it('a null `enable`: the rule is unknown, says why, and is counted as neither on nor off', () => {
    const r = rule({ enable: null, why: ['unknown'] })
    const text = /whether this rule is on makes no sense/
    expect(ruleOn(r)).toBeNull()
    for (const s of [nodeRuleStatus(r, N('node1'), []), clusterRuleStatus({ ...r, applies: [{ node: 'node1', active: false, why: ['unknown'] }] }, [N('node1')], []),
      guestRuleStatus(r, { node: 'node1', vmid: 5, nics: [], verified: true, backend: 'iptables', errors: [] }), groupRuleStatus(r, { used_by: [at5], used_by_partial: false }, d)]) {
      expect(s.label).toBe('Unknown')
      expect(s.why.join()).toMatch(text)
      expect(s.why.join()).not.toMatch(/could not be read|does not say enough/)
    }
    expect(ruleCount([r, rule()])).toEqual({ on: 1, total: 2, unsure: 1 })
    expect(levelRows({ ...d, cluster: { enabled: true, options: { values: {}, set: [] }, rules: [r] } }, null)[0]).toMatchObject({ rules: { on: 0, total: 1 }, rulesNote: 'not known of 1 whether it is on' })
  })
  it('null rules_on of a guest is not 0', () => {
    const lab = load('acme-lab')
    const guests = lab.guests.guests.map((g) => (g.vmid === 251 ? { ...g, rules_on: null } : g))
    const last = levelRows(lab.firewall, { guests, errors: [] }).at(-1)
    expect(last.rulesNote).toBe('not known of 1 guest how many are on')
    expect(guestStatus(guests.find((g) => g.vmid === 251), { clusterEnabled: true, errors: [] }).why.join()).not.toContain('none of its rules')
    expect(levelRows(lab.firewall, { guests: [{ ...guests.find((g) => g.vmid === 251) }], errors: [] }).at(-1).rules).toMatchObject({ on: null })
  })
  it('a guest that filters although its rules could not be read says so', () => {
    const errors = [err('guest.rules', 'node3', 1)]
    const s = guestStatus({ vmid: 1, node: 'node3', status: 'running', enabled: true, nics: [{ key: 'net0', firewall: true }], rules: null, rules_on: null, state: 'active', verified: true }, { clusterEnabled: true, errors })
    expect(s).toEqual({ tone: 'good', label: 'Filtering', why: ['could not be read: the rules of guest 1 (no answer in time)'] })
  })
  it('Policy forward: the cluster\'s value, set, default or not known; nothing at the other levels', () => {
    const rows = levelRows(load('acme-lab').firewall, null)
    expect(rows[0].policyForward).toMatchObject({ text: 'ACCEPT', known: true })
    expect(rows.slice(1).every((r) => r.policyForward === 'none')).toBe(true)
    expect(levelRows(load('lab2').firewall, null)[0].policyForward).toEqual({ text: 'Default (not known)', set: false, known: false })
  })
  it('a VNet: an unread one leaves "used by" open, one that names the group leaves its rules unknown, and says why', () => {
    for (const scope of ['cluster.vnets', 'cluster.vnets/web']) {
      const errors = [err('cluster.aliases'), err(scope)]
      expect(usedByNote({ used_by: [], used_by_partial: true }, { ...d, errors })).toMatch(scope.includes('/') ? /the firewall rules of VNet web/ : /the list of VNets/)
      expect(usedByPartial({ used_by: [] }, { ...d, errors })).toBe(true)
    }
    const g = { used_by: [ref('vnet', { vnet: 'web' })], used_by_partial: false }
    expect(groupRuleStatus(rule({ why: ['unknown'] }), g, { ...d, errors: [err('cluster.aliases')] })).toEqual({ tone: 'unknown', label: 'Unknown', why: ['a VNet uses this group, and what the firewall of a VNet does was not checked'] })
  })

  it('R1: a reference filters, does not, or nobody knows: "does not" only with a proof', () => {
    expect(refFilters(ref('cluster'), d)).toBe(false)
    expect(refFilters(ref('cluster', { pos: 1 }), d)).toBeNull()
    expect(refFilters(ref('node', { node: 'node1' }), d)).toBe(false)
    expect(refFilters(ref('node', { node: 'node1', pos: 1 }), d)).toBeNull()
    expect(refFilters(ref('node', { node: 'node9' }), d)).toBeNull()
    expect(refFilters(ref('vnet', { vnet: 'web' }), d)).toBeNull()
    expect(refFilters(at5, d, [row()])).toBe(false)
    expect(refFilters(at5, d, [row({ state: 'off', rules_on: null })])).toBe(false)
    expect(refFilters(at5, d, [row({ state: 'unknown' })])).toBeNull()
    expect(refFilters(at5, d, [row({ rules_on: null })])).toBeNull()
    expect(refFilters(at5, d, [])).toBeNull()
    expect(refFilters(at5, d, null)).toBeNull()
    expect(refFilters(at5, { ...d, errors: [err('guest.options', 'node1', 5)] }, [row({ state: 'off' })])).toBeNull()
    expect(refFilters(at5, { ...d, errors: [err('node.options', 'node1')] }, [row()])).toBeNull()
    expect(refFilters(at5, { ...d, cluster: { enabled: false, rules: [] } }, null)).toBe(false)
    expect(refFilters({ ...at5, active: true }, d, [row()])).toBe(true)
    expect(refFilters({ ...at5, active: true }, d, [row({ state: 'off' })])).toBeNull()
  })
  it('R2: unread guests are counted as unknown in the name and in the chip, which is then not green', () => {
    const lab = healthy(load('acme-lab'))
    const guests = lab.guests.guests.map((g) => (g.vmid === 251 ? { ...g, enabled: null, state: 'unknown' } : g))
    expect(levelRows(lab.firewall, { guests, errors: [] }).at(-1)).toMatchObject({ name: 'Guests (5 of 27 filtering, 1 unknown)', status: { tone: 'unknown', label: '5 of 27 filtering, 1 unknown' } })
  })
  it('R3: the older of two answers that disagree about the cluster says nothing about now, whichever it is', () => {
    const { firewall: on, guests } = healthy(load('acme-lab'))
    expect(answersDisagree(on, guests)).toBe(false)
    expect(answersDisagree(on, null)).toBe(false)
    expect(answersDisagree(on, { guests: [{ state: 'unknown' }] })).toBe(false)
    const off = { ...on, cluster: { ...on.cluster, enabled: false } }
    expect(answersDisagree(off, guests)).toBe(true)
    const row = levelRows(off, guests).at(-1)
    expect(row).toMatchObject({ name: 'Guests', status: { label: 'Unknown', why: ['the cluster firewall was on when this was read, and is off now'] } })
    expect(guestStatus(guests.guests.find((g) => g.vmid === 236), { clusterEnabled: false, errors: [] }).label).toBe('Unknown')
    const other = levelRows(off, guests, undefined, true)  // /firewall is the older one: its refresh failed
    expect(other[0]).toMatchObject({ configured: 'Unknown', status: { label: 'Unknown', why: ['the cluster firewall was off when this was read, and is on now'] } })
    expect(other.slice(0, -1).every((r) => r.status.label === 'Unknown')).toBe(true)
    expect(other.at(-1).status).toMatchObject({ tone: 'good', label: '6 of 27 filtering' })
    expect(other.at(-1).status.why).not.toContain('the cluster firewall is off')
  })
  it('"not running" never stands next to "Proxmox says: running" from an answer of another moment', () => {
    expect(serviceDown(N('node1'))).toBe('the service pve-firewall on node1 is not running')
  })
  it('R7: a guest whose run state is not known is counted as unknown, not as waiting', () => {
    const guests = [{ ...load('acme-lab').guests.guests.find((g) => g.vmid === 251), status: 'unknown' }]
    expect(guestCounts(guests)).toMatchObject({ filtering: 0, waiting: 0, unknown: 1 })
    const row = levelRows(load('acme-lab').firewall, { guests, errors: [] }).at(-1)
    expect(row).toMatchObject({ name: 'Guests (1 of 1 unknown)', status: { label: 'Unknown', why: ['not known of 1 guest whether it runs'] } })
  })
  it('R5: an answer without its data is a failed read, not an empty one', async () => {
    const api = (body) => createPveAdapter({ base: '', quiet: true, fetch: async () => ({ ok: true, status: 200, type: 'basic', json: async () => body }) })
    for (const data of [undefined, null, {}, [], 'x']) {
      const a = api({ data, fetched_at: 1 })
      for (const read of [a.getFirewall, a.getFirewallGuests, () => a.getVmFirewall('node1', 251)]) await expect(read(), JSON.stringify(data)).rejects.toMatchObject({ kind: 'invalid' })
    }
    expect(await api({ data: { guests: null, errors: [] }, fetched_at: 1, stale: true }).getFirewallGuests()).toEqual({ guests: null, errors: [], at: 1, stale: true })
  })
  it('/network belongs to a cluster, and the search finds the page', () => {
    expect(cp('/network/firewall', 'lab2')).toBe('/c/lab2/network/firewall')
    const idx = buildIndex({ guests: [], nodes: [], storageConfig: [] }, { cid: 'lab2', name: 'lab2', show: true })
    for (const q of ['network', 'firewall', 'Security g']) expect(searchIndex(idx, q).map((r) => [r.title, r.to]), q).toContainEqual(['Network', '/network'])
  })
})

it('"Not active only" keeps the rows with that chip and counts the unknown ones it hides', () => {
  const rows = ['Active', 'Not active', 'Unknown', 'Active on 1 of 5 nodes'].map((label) => ({ status: { label } }))
  expect(filterRows(rows, false).shown).toHaveLength(4)
  expect(filterRows(rows, true)).toEqual({ shown: [rows[1]], inactive: 1, hiddenUnknown: 1 })
})
