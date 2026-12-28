// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: the words of Network, SDN. The answers are the API's own (fixtures/clu-01-synthetic/sdn-*.json; pytest compares them with the routes).
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { createPveAdapter } from '../data/pve'
import { groupErrors } from './firewall'
import { sides } from './network'
import { FIELDS, asItem, guestsUnsure, isSaid, mayWait, setFields, stagedNetworks, stateOf, vnetCount, vnetStatus, waiting, waitingStatus, zoneStatus, zoneTypeText } from './sdn'

const load = (name) => JSON.parse(readFileSync(fileURLToPath(new URL(`../../fixtures/clu-01-synthetic/sdn-${name}.json`, import.meta.url)), 'utf8'))
const ACME = load('acme-lab').sdn
const CASES = Object.fromEntries(Object.entries(load('cases')).map(([k, v]) => [k, v.sdn]))
const EVERY = [ACME, load('lab2').sdn, ...Object.values(CASES)]
const zone = (d, name) => d.zones.find((z) => z.zone === name)
const vnet = (d, name) => d.vnets.find((v) => v.vnet === name)
const objects = (d) => [...(d.zones ?? []).map((o) => ['zone', o]), ...(d.vnets ?? []).flatMap((v) => [['vnet', v], ...(v.subnets ?? []).map((s) => ['subnet', s])])]
const Z = (nodes, over = {}) => ({ zone: 'a', type: 'vlan', state: null, running: {}, pending: null, nodes, vnets: 0, ...over })
const N = (node, state, reason = null) => ({ node, state, reason })

describe('a waiting value is never given as the running one', () => {
  it('holds for every field of every object in every recorded answer', () => {
    let two = 0
    for (const d of EVERY) for (const [kind, o] of objects(d)) for (const f of FIELDS[kind]) {
      const s = sides(asItem(o, kind), f)
      const [runs, waits] = [o.running, o.pending]
      expect(Object.hasOwn(s, 'now'), `${kind} ${f}`).toBe(runs !== null)
      expect(Object.hasOwn(s, 'staged'), `${kind} ${f}`).toBe(runs === null || (waits !== null && (Object.hasOwn(waits, f) || (f === 'other' && Object.hasOwn(waits, 'other_removed')))))
      if (Object.hasOwn(s, 'now') && Object.hasOwn(s, 'staged')) two++
    }
    expect(two).toBeGreaterThan(30)
  })
  it('acme-lab: the limit that goes, the tag, the alias that is taken away, and what is new', () => {
    expect(sides(asItem(zone(ACME, 'dmz'), 'zone'), 'nodes')).toEqual({ now: ['node3'], staged: 'all nodes' })
    expect(sides(asItem(vnet(ACME, 'voice'), 'vnet'), 'tag')).toEqual({ now: 20, staged: 21 })
    expect(sides(asItem(vnet(ACME, 'voice'), 'vnet'), 'alias')).toEqual({ now: 'Phones', staged: null })
    expect(sides(asItem(vnet(ACME, 'print'), 'vnet'), 'isolate_ports')).toEqual({ staged: 'yes' })
    expect(sides(asItem(vnet(ACME, 'visitor'), 'vnet'), 'tag')).toEqual({ now: 30 })
  })
  it('names what Overvisor does not know, on its side', () => {
    const o = asItem(zone(CASES['every setting of a zone changes'], 'office'), 'zone')
    expect(sides(o, 'other')).toEqual({ now: null, staged: ['vxlan-port'] })
    expect(isSaid(o, 'other')).toBe(true)
    expect(isSaid(asItem(zone(ACME, 'lab'), 'zone'), 'other')).toBe(false)
    expect(setFields(zone(ACME, 'dmz'), 'zone')).toEqual(['bridge', 'nodes', 'ipam'])
  })
})

describe('fix round 1 (SDN-01, 3.8)', () => {
  const V = (running, pending) => ({ vnet: 'v', state: 'changed', running, pending, subnets: [] })
  it('F1: the type is running or staged like every other setting', () => {
    expect(sides(asItem({ ...Z([]), state: 'changed', pending: { type: 'vxlan' } }, 'zone'), 'type')).toEqual({ now: 'VLAN', staged: 'VXLAN' })
    expect(sides(asItem({ ...Z([]), type: 'unknown', state: 'changed', pending: { type: 'simple' } }, 'zone'), 'type')).toEqual({ now: 'Unknown', staged: 'Simple' })
    expect(sides(asItem(zone(ACME, 'tunnel'), 'zone'), 'type')).toEqual({ staged: 'VXLAN' })
    expect(sides(asItem(zone(ACME, 'lab'), 'zone'), 'type')).toEqual({ now: 'VLAN' })
    expect(sides(asItem({ ...Z([]), state: 'deleted' }, 'zone'), 'type')).toEqual({ now: 'VLAN' })
    expect(waitingStatus({ ...Z([]), state: 'changed', pending: { type: 'vxlan', mtu: 1450 } }, 'zone').why).toEqual(['Type, MTU'])
  })
  it('F4: the nodes whose own staged network goes along, and those of which that is not known', () => {
    expect(stagedNetworks(ACME)).toEqual({ staged: ['node3'], unknown: ['node5'] })
    expect(stagedNetworks(CASES['a node\'s network'])).toEqual({ staged: [], unknown: ['lab-b'] })
    expect(stagedNetworks(CASES['a guest'])).toEqual({ staged: [], unknown: [] })
  })
  it('F5: an alias that looks the same on both sides after the cut says that it changed', () => {
    const cut = 'Guests, password: <redacted>'
    expect(sides(asItem(V({ alias: cut }, { alias: cut }), 'vnet'), 'alias')).toEqual({ now: cut, staged: 'changed, content hidden' })
    expect(sides(asItem(V({ alias: 'One' }, { alias: cut }), 'vnet'), 'alias')).toEqual({ now: 'One', staged: cut })
  })
  it('F6: a setting that is not known and goes is not like one that comes', () => {
    const o = { ...Z([]), state: 'changed', running: { other: ['a', 'b'] }, pending: { other: ['b'], other_removed: ['a'] } }
    expect(sides(asItem(o, 'zone'), 'other')).toEqual({ now: ['a', 'b'], staged: ['b', 'a taken away'] })
    const only = { ...o, pending: { other_removed: ['a'] } }
    expect(sides(asItem(only, 'zone'), 'other').staged).toEqual(['a taken away'])
    expect(waitingStatus(only, 'zone').why).toEqual(['Other settings'])
    expect(setFields(only, 'zone')).toEqual(['other'])
  })
})

describe('what waits', () => {
  it('says new, changed with the fields, deleted, and a word it does not know', () => {
    expect(waitingStatus(zone(ACME, 'tunnel'), 'zone')).toEqual({ tone: 'warn', label: 'New, not applied', why: [] })
    expect(waitingStatus(vnet(ACME, 'voice'), 'vnet')).toEqual({ tone: 'warn', label: 'Changed, not applied', why: ['Alias, Tag'] })
    expect(waitingStatus(vnet(ACME, 'visitor'), 'vnet')).toEqual({ tone: 'warn', label: 'Deleted, not applied', why: [] })
    expect(waitingStatus(vnet(ACME, 'staff'), 'vnet')).toBeNull()
    expect(waitingStatus(zone(CASES['a state that is not known'], 'office'), 'zone')).toEqual({ tone: 'unknown', label: 'Unknown', why: ['Bridge'] })
    expect(waitingStatus({ ...Z([]), state: 'changed', pending: {} }, 'zone').why).toEqual(['what changes is not known'])
  })
  it('a VNet whose subnet waits says so', () => {
    expect(waitingStatus(vnet(ACME, 'apps'), 'vnet')).toEqual({ tone: 'warn', label: '1 subnet, not applied', why: [] })
    const v = vnet(CASES['subnets of every state'], 'staff')
    expect(waitingStatus(v, 'vnet').label).toBe('3 subnets, not applied')
    expect(waitingStatus({ ...v, state: 'changed', pending: { tag: 5 } }, 'vnet')).toEqual({ tone: 'warn', label: 'Changed, not applied', why: ['Tag', '3 subnets'] })
  })
  it('counts the objects, and says when it is not known', () => {
    expect(waiting(ACME)).toEqual({ count: 7, parts: ['2 zones', '3 VNets', '1 subnet', '1 controller'], unsure: false })
    expect(waiting(CASES['every other kind waits'])).toEqual({ count: 5, parts: ['1 controller', '2 fabric objects', '1 route map entry', '1 prefix list'], unsure: false })
    expect(waiting(CASES['one zone'])).toEqual({ count: 0, parts: [], unsure: false })
    expect(waiting(CASES['the others'])).toMatchObject({ count: 0, unsure: true })
    expect([ACME, CASES['one zone'], CASES['the others'], CASES.subnets, CASES['a guest']].map(mayWait)).toEqual([true, false, true, true, false])
  })
  it('how many VNets a zone has now, and will have', () => {
    expect(['dmz', 'internal', 'office', 'tunnel'].map((n) => sides(vnetCount(zone(ACME, n), ACME.vnets), 'vnets'))).toEqual([{ now: 1, staged: 0 }, { now: 1 }, { now: 2, staged: 3 }, { staged: 0 }])
    const moved = CASES['a VNet changes its zone']
    expect(['branch', 'office'].map((n) => sides(vnetCount(zone(moved, n), moved.vnets), 'vnets'))).toEqual([{ staged: 1 }, { now: 1, staged: 0 }])
    expect(sides(vnetCount(zone(CASES.VNets, 'office'), null), 'vnets')).toEqual({ now: 'unknown' })
  })
})

describe('the state', () => {
  it('of a zone: an error first, with Proxmox\'s reason and the node', () => {
    expect(zoneStatus(zone(ACME, 'lab'))).toEqual({ tone: 'bad', label: 'Error', why: ['missing vmbr7 on node4'] })
    expect(zoneStatus(zone(ACME, 'internal'))).toEqual({ tone: 'good', label: 'OK', why: ['node5 is offline'] })
    expect(zoneStatus(zone(ACME, 'tunnel'))).toEqual({ tone: 'none', label: 'Not running', why: [] })
    expect(zoneStatus(Z([N('a', 'error', 'x'), N('b', 'error', 'x'), N('c', 'error'), N('d', 'offline'), N('e', 'ok')])))
      .toEqual({ tone: 'bad', label: 'Error', why: ['x on a, b', 'reason not known on c', 'd is offline'] })
  })
  it('of a zone: what is not known is never OK', () => {
    expect(zoneStatus(Z([N('a', 'ok'), N('b', 'unknown', 'Proxmox reports no state')]))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['Proxmox reports no state on b'] })
    expect(zoneStatus(Z([N('a', 'unknown')]))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['not read on a'] })
    expect(zoneStatus(Z([N('a', 'offline')]))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['a is offline'] })
    expect(zoneStatus(Z([]))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['on no known node'] })
  })
  it('of a VNet: its own problem, else its zone', () => {
    expect(vnetStatus(vnet(ACME, 'bench'), ACME.zones)).toEqual({ tone: 'bad', label: 'Error', why: ['missing vmbr7 on node4'] })
    expect(vnetStatus(vnet(ACME, 'apps'), ACME.zones)).toEqual({ tone: 'good', label: 'OK', why: ['node5 is offline'] })
    expect(vnetStatus(vnet(ACME, 'print'), ACME.zones).label).toBe('Not running')
    expect(vnetStatus({ ...vnet(ACME, 'bench'), problems: [] }, ACME.zones)).toEqual({ tone: 'unknown', label: 'Unknown', why: ['its zone lab has an error on node4'] })
    expect(vnetStatus(vnet(ACME, 'apps'), null)).toEqual({ tone: 'unknown', label: 'Unknown', why: ['its zone internal is not read'] })
    expect(vnetStatus({ ...vnet(ACME, 'apps'), running: {} }, ACME.zones)).toEqual({ tone: 'unknown', label: 'Unknown', why: ['its zone is not known'] })
  })
  it('of the list of guests: not whole when any node is offline or a guest was not read', () => {
    expect([ACME, CASES['a guest'], CASES['one zone'], CASES['a node\'s network']].map(guestsUnsure)).toEqual([true, true, false, false])
  })
})

describe('words', () => {
  it('a type that is not known keeps its name', () => {
    expect(['simple', 'vlan', 'qinq', 'vxlan', 'evpn', 'newkind', 'constructor'].map(zoneTypeText)).toEqual(['Simple', 'VLAN', 'QinQ', 'VXLAN', 'EVPN', 'newkind', 'constructor'])
  })
  it('every part that could not be read has words of its own', () => {
    for (const d of EVERY) for (const g of groupErrors(d.errors)) expect(g.part).not.toMatch(/^[a-z]+[./][a-z]/)
    expect(stateOf(null)).toBeNull()
  })
})

describe('the adapter', () => {
  const answer = (body) => createPveAdapter({ base: '/api/v1', quiet: true, fetch: async () => ({ ok: true, status: 200, type: 'basic', json: async () => body }) })
  it('an answer without its data was not read, never "nothing"', async () => {
    expect(await answer({ data: ACME, fetched_at: 5, stale: true }).getSdn()).toEqual({ ...ACME, at: 5, stale: true })
    for (const data of [null, {}, 'x']) {
      await expect(answer({ data, fetched_at: 5, stale: false }).getSdn()).rejects.toMatchObject({ kind: 'invalid' })
      await expect(answer({ data, fetched_at: 5, stale: false }).getSdnDryRun('node1')).rejects.toMatchObject({ kind: 'invalid' })
    }
    await expect(answer({ data: {} }).getSdnDryRun('../x')).rejects.toThrow('invalid node name')
  })
})
