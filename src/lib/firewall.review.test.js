// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 1, UI half: an independent review. A test whose name starts with a
// finding's number (R2, R3, …) FAILS until that finding is settled. The "gap" tests pass: they hold behaviour that is right
// today and that firewall.test.js does not notice when it breaks.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  anyRule, clusterRuleStatus, clusterStatus, errorText, groupRuleStatus, guestCounts, guestStatus, levelRows, nodeRuleStatus, nodeStatus, partWhy,
} from './firewall'
import { healthy } from './fwhealthy.test-util'

const root = fileURLToPath(new URL('../..', import.meta.url))
const load = () => JSON.parse(readFileSync(`${root}fixtures/clu-01-synthetic/firewall-acme-lab.json`, 'utf8'))
const err = (scope, node = null, vmid = null, error = 'timeout') => ({ scope, node, vmid, error })
const unread = (g) => ({ ...g, enabled: null, nics: null, rules: null, rules_on: null, state: 'unknown', verified: false })
const N = (node, over = {}) => ({ node, online: true, host_enabled: true, backend: 'iptables', services: { pve_firewall: 'running', proxmox_firewall: 'running' }, state: 'active', rules: [], ...over })
const web1 = () => load().guests.guests.find((g) => g.vmid === 251)

describe('findings', () => {
  it('R2: guests that were not read are not counted as "0 of 23 filtering"', () => {
    const { firewall, guests } = load()
    const row = levelRows(firewall, { guests: guests.guests.map(unread), errors: [] }).at(-1)
    expect(row.status.label).toBe('Unknown')
    expect(row.name).not.toContain('0 of 23 filtering')
  })
  it('R3: the cluster firewall is off, the older answer about the guests says active: nothing is shown as filtering', () => {
    const { firewall: d, guests } = load()
    d.cluster.enabled = false
    expect(guestStatus(web1(), { clusterEnabled: false, errors: [] }).label).not.toBe('Filtering')
    expect(levelRows(d, guests).at(-1).status.tone).not.toBe('good')
  })
  it('R3: the other way round: "Not filtering" always has a reason', () => {
    expect(guestStatus({ ...web1(), state: 'cluster_off' }, { clusterEnabled: true, errors: [] }).why).not.toEqual([])
  })
  it('R6: "the node is offline" is said only when the API said unreachable', () => {
    expect(errorText(err('guest', 'node1', 251, 'timeout'))).toContain('no answer in time')
    expect(errorText(err('node', 'node1', null, 'not_permitted'))).toContain('does not permit')
  })
  it('R7: a guest whose run state is not known is not called "not running", and not green either', () => {
    for (const status of ['unknown', null]) {
      const s = guestStatus({ ...web1(), status }, { clusterEnabled: true, errors: [] })
      expect(s.why, String(status)).not.toContain('the guest is not running')
      expect(s.label, String(status)).not.toBe('Filtering')
    }
  })
})

describe('gap: right today, and nothing noticed when it broke', () => {
  it('Levels: a node that was not read is Unknown in every column, not Off and not iptables', () => {
    const { firewall: d, guests } = healthy(load())
    d.nodes = d.nodes.map((n) => (n.node === 'node4' ? { ...n, online: false, options: null, host_enabled: null, backend: null, services: null, state: 'unknown', rules: null } : n))
    expect(levelRows(d, guests).find((r) => r.name === 'node4')).toMatchObject({ configured: 'Unknown', backend: 'Unknown', rules: null, status: { label: 'Unknown' } })
    expect(clusterStatus({ ...d, errors: [] }).why).toContain('unknown on node4')
  })
  it('Levels: no guest read: Unknown and no rule count', () => {
    const { firewall, guests } = load()
    expect(levelRows(firewall, { guests: guests.guests.map(unread), errors: [] }).at(-1)).toMatchObject({ rules: null, status: { tone: 'unknown', label: 'Unknown' } })
  })
  it('Levels: only unverified guests filter: not green; stopped ones are named', () => {
    const { firewall: d } = load()
    const g = { ...web1(), verified: false }
    expect(levelRows(d, { guests: [g], errors: [] }).at(-1).status.tone).toBe('unknown')
    const two = [web1(), { ...web1(), vmid: 900, status: 'stopped' }]
    expect(guestCounts(two)).toMatchObject({ filtering: 1, waiting: 1 })
    expect(levelRows(d, { guests: two, errors: [] }).at(-1).status.why).toContain('1 more when it runs')
  })
  it('a guest on nftables is never green, also when it is stopped', () => {
    const g = { ...web1(), verified: false }
    expect(guestStatus(g, { clusterEnabled: true, errors: [] }).tone).toBe('unknown')
    expect(guestStatus({ ...g, status: 'stopped' }, { clusterEnabled: true, errors: [] }).why).toContain('what the nftables firewall does with guests was not checked')
  })
  it('a node: cluster off and its own switch off are both named; without a rule it is no warning', () => {
    expect(nodeStatus(N('n', { state: 'cluster_off', host_enabled: false }), [], [])).toEqual({ tone: 'none', label: 'Not filtering', why: ['the cluster firewall is off', 'the firewall of n is off'] })
    expect(nodeStatus(N('n', { state: 'off', host_enabled: false }), [], [{}]).tone).toBe('warn')
  })
  it('a cluster rule that is inactive on one node and unknown on another is unknown', () => {
    const applies = [{ node: 'a', active: false, why: ['node_off'] }, { node: 'b', active: false, why: ['unknown'] }]
    expect(clusterRuleStatus({ type: 'in', active: false, why: [], applies }, [N('a'), N('b')], []).label).toBe('Unknown')
  })
  it('the reason names this guest\'s part, not another\'s; the node list counts for a node; more than three are counted', () => {
    expect(partWhy([err('guest.rules', 'node1', 9)], 'guest.rules', null, 5)).not.toContain('guest 9')
    const unknown = { type: 'in', active: false, why: ['unknown'] }
    expect(nodeRuleStatus(unknown, N('a'), [err('nodes')]).why[0]).toContain('the list of nodes')
    const four = ['options', 'rules', 'services/pve-firewall', 'services/proxmox-firewall'].map((s) => err(`node.${s}`, 'a'))
    expect(nodeRuleStatus(unknown, N('a'), four).why[0]).toContain('and 1 more')
    expect(guestStatus(unread(web1()), { clusterEnabled: true, errors: [err('node.rules', 'node1')] }).why[0]).not.toContain('node1')
  })
  it('a group needs nftables only on the iptables nodes that use it', () => {
    const d = { cluster: { rules: [] }, nodes: [N('a'), N('b', { backend: 'nftables' })], errors: [] }
    expect(groupRuleStatus({ type: 'forward', active: false, why: ['needs_nftables'] }, { used_by: [{ level: 'cluster' }], used_by_partial: false }, d).why).toEqual(['needs the nftables firewall on a'])
  })
  it('rules only in a group, or only at a guest, are rules too', () => {
    const none = { cluster: { rules: [] }, nodes: [], groups: [] }
    expect(anyRule({ ...none, groups: [{ rules: [{}] }] }, null)).toBe(true)
    expect(anyRule(none, { guests: [{ rules: 1 }] })).toBe(true)
  })
})
