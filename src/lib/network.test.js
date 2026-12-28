// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: the words of Network, Nodes. The answers are the API's own (fixtures/clu-01-synthetic/network-*.json; pytest compares them with the route).
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { createPveAdapter } from '../data/pve'
import { buildIndex, searchIndex } from '../components/CommandPalette'
import { cp } from './cluster'
import { partText } from './firewall'
import {
  AFTER, CARRIED, FIELDS, HOW, carried, carryOptions, changedFields, diffLines, fieldText, filterNodes, linkStatus, mayCarry, nodeStatus, pendingStatus, sides, stagedStatus, unknownText, unknowns, viaText,
} from './network'

const load = (name) => JSON.parse(readFileSync(fileURLToPath(new URL(`../../fixtures/clu-01-synthetic/network-${name}.json`, import.meta.url)), 'utf8'))
const ACME = load('acme-lab')
const CASES = load('cases')
const EVERY = [ACME, load('lab2'), ...Object.values(CASES)]
const nodeOf = (d, name) => d.nodes.find((n) => n.node === name)
const at = (d, node, iface) => nodeOf(d, node).interfaces.find((i) => i.iface === iface)
const chip = (what, detail, how = 'address', via = [], after = how === 'staged', by = null) => ({ what, detail, how, via, after, by })
const I = (over = {}) => ({ iface: 'eno1', type: 'eth', active: true, autostart: true, addresses: [], gateway: null, gateway6: null, mtu: null, members: [], on: [], vlan: null, vlan_aware: null, vids: null,
  bond: null, sdn: false, comment: null, staged: null, running: null, carries: [], ...over })

describe('a staged value is never given as the running one', () => {
  it('holds for every field of every interface in every recorded answer', () => {
    let touched = 0
    for (const d of EVERY) for (const n of d.nodes) for (const i of n.interfaces) for (const f of FIELDS) {
      const s = sides(i, f)
      const inRunning = i.running && Object.hasOwn(i.running, f)
      if (i.staged === 'new') expect(s).toEqual({ staged: i[f] })
      else if (i.staged === 'removed') expect(s).toEqual({ now: inRunning ? i.running[f] : i[f] })
      else if (inRunning) { touched++; expect(s).toEqual({ now: i.running[f], staged: i[f] }) } else expect(s).toEqual({ now: i[f] })
    }
    expect(touched).toBeGreaterThan(30)
  })
  it('acme-lab: the MTU of eno1 on node3, the new VLAN, the bridge that is taken away', () => {
    expect(sides(at(ACME, 'node3', 'eno1'), 'mtu')).toEqual({ now: null, staged: 9000 })
    expect(stagedStatus(at(ACME, 'node3', 'eno1'))).toEqual({ tone: 'warn', label: 'Changed, not applied', why: ['MTU'] })
    expect(stagedStatus(at(ACME, 'node3', 'bond0.40'))).toEqual({ tone: 'warn', label: 'New, not applied', why: [] })
    expect(stagedStatus(at(ACME, 'node3', 'vmbr9'))).toEqual({ tone: 'warn', label: 'Removed, not applied', why: [] })
    expect(stagedStatus(at(ACME, 'node3', 'vmbr0'))).toBeNull()
  })
  it('the type, and an address from DHCP', () => {
    const vmbr1 = at(CASES['staged: a bridge of Open vSwitch in place of a Linux bridge'], 'lab-a', 'vmbr1')
    expect(sides(vmbr1, 'type')).toEqual({ now: 'bridge', staged: 'OVSBridge' })
    expect(changedFields(vmbr1)[0]).toBe('Type')
    expect(sides(at(CASES['staged: from DHCP to a fixed address'], 'lab-a', 'eno2'), 'addresses')).toEqual({ now: 'unknown', staged: ['10.20.50.31/24'] })
  })
  it('names the fields that change, and says when it is none of the page\'s', () => {
    expect(changedFields(at(CASES['staged: another address'], 'lab-a', 'vmbr0'))).toEqual(['Address', 'MTU'])
    expect(stagedStatus(at(CASES['staged: only what the page does not show'], 'lab-a', 'vmbr0')).why).toEqual(['only in the diff'])
    expect(changedFields(at(CASES['staged: every value of a bond, a bridge and a VLAN'], 'lab-a', 'vmbr0'))).toEqual(['VLAN-aware', 'VLANs', 'Comment'])
    // everything unknown is one word, not twelve
    expect(stagedStatus(at(CASES['staged: not a diff'], 'lab-a', 'vmbr0')).why).toEqual(['what changes is not known'])
  })
  it('the node says how many, and that a part was not understood', () => {
    expect(pendingStatus(nodeOf(ACME, 'node3').pending)).toEqual({ tone: 'warn', label: 'Staged, not applied: 3 interfaces', why: [] })
    expect(pendingStatus(nodeOf(ACME, 'node1').pending)).toBeNull()
    expect(pendingStatus({ text: 'x', interfaces: ['a'], complete: false })).toEqual({ tone: 'warn', label: 'Staged, not applied: 1 interface', why: ['the staged change could not be read completely'] })
    expect(pendingStatus({ text: 'x', interfaces: [], complete: true }).label).toBe('Staged, not applied')
  })
})

describe('the diff', () => {
  it('two lines that look alike because of what was cut are marked, and no others', () => {
    const p = nodeOf(CASES['staged: a secret that is changed'], 'lab-a').pending
    const marked = diffLines(p).filter((l) => l.hidden)
    expect(marked).toEqual([{ text: '-\tpost-up /usr/bin/tunnel <redacted>', hidden: true, side: 'now' }, { text: '+\tpost-up /usr/bin/tunnel <redacted>', hidden: true, side: 'staged' }])
    expect(diffLines(nodeOf(ACME, 'node3').pending).some((l) => l.hidden)).toBe(false)
    expect(diffLines({ text: '--- a\n+++ b\n@@ -1 +1 @@\n x\n' }).map((l) => l.side)).toEqual(['head', 'head', 'head', null])
  })
})

describe('the state of a link', () => {
  const by = (...list) => new Map(list.map((i) => [i.iface, i]))
  const down = (over) => I({ active: false, ...over })
  it('amber only when it should be up', () => {
    expect(linkStatus(I(), by())).toMatchObject({ tone: 'good', label: 'Up' })
    expect(linkStatus(down(), by())).toMatchObject({ tone: 'warn', label: 'Down' })
    expect(linkStatus(down({ autostart: false }), by())).toMatchObject({ tone: 'none', label: 'Down' })
    expect(linkStatus(I({ active: null }), by())).toMatchObject({ tone: 'unknown', label: 'Unknown' })
  })
  it('a card without "auto" under a bridge that starts with the node should be up too, over any number of steps', () => {
    const d = CASES['links that are down']
    const all = new Map(nodeOf(d, 'lab-a').interfaces.map((i) => [i.iface, i]))
    expect(Object.fromEntries([...all].map(([k, i]) => [k, linkStatus(i, all).tone]))).toEqual({ eno1: 'warn', eno2: 'none', eno3: 'unknown', eno4: 'warn', vmbr0: 'good', vmbr1: 'warn' })
    const bond = I({ iface: 'bond0', type: 'bond', autostart: false, on: ['vmbr0'] })
    const card = down({ autostart: false, on: ['bond0'] })
    expect(linkStatus(card, by(card, bond, I({ iface: 'vmbr0' }))).tone).toBe('warn')
    expect(linkStatus(card, by(card, bond, I({ iface: 'vmbr0', autostart: false }))).tone).toBe('none')
    const loop = down({ autostart: false, on: ['eno1'] })
    expect(linkStatus(loop, by(loop)).tone).toBe('none')
    // the card that a VLAN runs on
    const raw = down({ autostart: false })
    expect(linkStatus(raw, by(raw, I({ iface: 'eno1.5', type: 'vlan', vlan: { id: 5, raw_device: 'eno1' } }))).tone).toBe('warn')
  })
  it('goes by what runs, not by what is staged', () => {
    expect(linkStatus(at(CASES['staged: starts with the node'], 'lab-a', 'eno2'), new Map())).toMatchObject({ tone: 'none', label: 'Down' })
    expect(linkStatus(down({ staged: 'changed', autostart: false, running: { autostart: true } }), by())).toMatchObject({ tone: 'warn' })
    expect(linkStatus(at(ACME, 'node3', 'bond0.40'), new Map())).toEqual({ tone: 'none', label: 'Not running', why: [] })
    expect(linkStatus(at(ACME, 'node3', 'vmbr9'), new Map()).label).toBe('Unknown')
    // whether it should be up is not known: no amber, and it says so
    expect(linkStatus(down({ staged: 'changed', running: { autostart: 'unknown' } }), by())).toEqual({ tone: 'none', label: 'Down', why: ['not known whether it should be up'] })
  })
})

describe('what an interface carries', () => {
  it('management, corosync and storage come first and stand out; one chip for each kind', () => {
    const got = carried(at(ACME, 'node1', 'ens1f0'))
    expect(got.map((c) => [c.what, c.critical, c.items, c.more])).toEqual([
      ['management', true, [], 0], ['corosync', true, ['link 0'], 0], ['storage', true, ['files-smb', 'san-iscsi'], 1],
      ['migration', false, [], 0], ['backup', false, ['backup-a', 'backup-a-enc'], 1], ['guests', false, ['11 guests, 9 running'], 0]])
    expect(carried(at(CASES['many storages'], 'lab-a', 'vmbr0')).find((c) => c.what === 'storage')).toMatchObject({ items: ['nfs1', 'nfs2'], more: 3 })
    expect(carried(at(CASES['guests in VLANs'], 'lab-a', 'vmbr0')).find((c) => c.what === 'guests')).toMatchObject({ items: ['1 guest, 1 running', 'VLAN 10: 1 guest, 1 running'], more: 4 })
  })
  it('the links are in the order of their numbers', () => {
    expect(carried(at(CASES['many names'], 'lab-a', 'vmbr0')).find((c) => c.what === 'corosync').items).toEqual(['link 0', 'link 1'])
  })
  it('a storage with several addresses is named once', () => {
    expect(carried(I({ carries: [chip('storage', 'ceph, 10.20.0.1'), chip('storage', 'ceph, 10.20.0.2')] }))[0]).toMatchObject({ items: ['ceph'], more: 0 })
  })
  it('what only the staged change would bring is a chip of its own', () => {
    expect(carried(at(CASES['staged: a new way to a storage'], 'lab-a', 'eno2'))).toEqual([{ key: 'storage-staged', what: 'storage', label: 'Storage', critical: true, staged: true, items: ['san2'], more: 0 }])
    const both = carried(I({ carries: [chip('storage', 'a, 10.20.0.1'), chip('storage', 'b, 10.20.0.2', 'staged')] }))
    expect(both.map((c) => [c.staged, c.items])).toEqual([[false, ['a']], [true, ['b']]])
  })
  it('nothing the API says is lost: every chip is in one of ours or is an unknown', () => {
    for (const d of EVERY) for (const n of d.nodes) for (const i of n.interfaces) {
      const ours = carried(i)
      for (const c of i.carries) {
        if (c.what === 'unknown') { expect(unknowns(i, c.after)).toContain(c.detail); expect(unknowns(i, !c.after)).not.toContain(c.detail) }
        else expect(ours.some((o) => o.what === c.what && o.staged === c.after && c.after === (c.how === 'staged')), `${n.node} ${i.iface} ${c.what}`).toBe(true)
      }
    }
  })
  it('an unknown that is only true once the change is applied stands apart from those of now', () => {
    const vmbr0 = at(CASES['staged: another address'], 'lab-a', 'vmbr0')
    expect(unknowns(vmbr0)).toEqual(['storage nfs1: its server is a name, nas1.acme.example'])
    expect(unknowns(vmbr0, true)).toEqual(['corosync link 0', 'management', 'migration'].map((w) => `${w}: no interface has the address 10.20.0.31`))
    expect(carried(vmbr0).some((c) => c.staged)).toBe(false)
  })
  it('a storage that the node serves, and a zone that will run here', () => {
    expect(carried(at(CASES['a node that serves a storage'], 'lab-a', 'eno2'))).toMatchObject([{ what: 'storage', critical: true, staged: false, items: ['files1'] }])
    expect(HOW.serves).toBe('this node serves it')
    expect(carried(at(CASES['sdn: a zone that will run on every node'], 'lab-a', 'eno2'))).toMatchObject([{ what: 'sdn', staged: true }])
    expect(nodeOf(CASES['sdn: a zone that will run on every node'], 'lab-a').pending).toBeNull()
  })
  it('every way of knowing it has words', () => {
    for (const d of EVERY) for (const n of d.nodes) for (const i of n.interfaces) for (const c of i.carries) if (c.what !== 'unknown') expect(HOW[c.how], c.how).toBeTruthy()
  })
  it('a kind that this version does not know is shown by its name', () => {
    expect(carried(I({ carries: [chip('telemetry', 'x, y')] }))[0]).toMatchObject({ what: 'telemetry', label: 'telemetry', items: ['x, y'], critical: false })
  })
  it('"Unknown" says what about, in the order of the reasons; a reason without a kind may be about anything, so it says nothing more', () => {
    const [storage, sdn, guests, dhcp] = ['storage san2: may carry another path', 'SDN: the list of zones could not be read', 'guests: 1 guest on vmbr9, which this node does not list', 'its own address, subnet and gateway are not known']
    expect(unknownText([storage])).toBe('Unknown: storage')
    expect(unknownText([sdn, guests, 'SDN: another'])).toBe('Unknown: SDN, guests')
    expect(unknownText(['corosync link 0: its address is a name, a.example', storage])).toBe('Unknown: corosync, storage')
    expect(unknownText([dhcp])).toBe('Unknown')
    expect(unknownText([storage, dhcp, guests])).toBe('Unknown')
    expect(unknownText([])).toBe('Unknown')
    expect(unknownText(unknowns(at(CASES['guests on a bridge that is not listed'], 'lab-a', 'bond0')))).toBe('Unknown: guests')
    expect(unknownText(unknowns(at(CASES['a card that is up, and nobody says what for'], 'lab-a', 'eno2')))).toBe('Unknown')
  })
  it('which apply would bring it: the node\'s own, or SDN\'s', () => {
    const { carries } = at(CASES['sdn: and a staged change'], 'lab-a', 'eno3')
    expect(carries.filter((c) => c.after).map((c) => [c.what, c.by])).toEqual([['guests', null], ['sdn', 'sdn']])
    const known = AFTER.map((a) => a.by)
    for (const d of EVERY) for (const n of d.nodes) for (const i of n.interfaces) for (const c of i.carries) { expect(known).toContain(c.by); if (c.by) expect(c.after).toBe(true) }
  })
  it('says from where it is handed down', () => {
    expect(viaText([])).toBeNull()
    expect(viaText(['vmbr0'])).toBe('from vmbr0')
    expect(viaText(['vmbr0', 'bond0'])).toBe('from vmbr0 through bond0')
  })
})

describe('the filters', () => {
  const names = (list) => list.flatMap((n) => n.interfaces.map((i) => `${n.node}/${i.iface}`))
  it('by node and by what is carried', () => {
    expect(names(filterNodes(ACME.nodes, { node: 'node2', carries: 'migration' }))).toEqual(['node2/bond0', 'node2/bond0.31', 'node2/ens1f0', 'node2/ens1f1'])
    expect(filterNodes(ACME.nodes, { node: 'node9' })).toEqual([])
    expect(filterNodes(ACME.nodes, {})).toEqual(ACME.nodes)
  })
  it('a node that was not read stays: nobody knows what it carries', () => {
    expect(filterNodes(ACME.nodes, { carries: 'sdn' }).map((n) => n.node)).toEqual(['node5'])
  })
  it('what may carry it stays too, with its Unknown chip', () => {
    const vmbr0 = at(CASES['failed: storage'], 'lab-a', 'vmbr0')
    expect([mayCarry(vmbr0, 'storage'), mayCarry(vmbr0, 'backup'), mayCarry(vmbr0, 'corosync'), mayCarry(vmbr0, 'sdn')]).toEqual([true, true, true, false])
    expect(mayCarry(at(CASES['failed: corosync'], 'lab-a', 'vmbr0'), 'corosync')).toBe(true)
    expect(mayCarry(at(CASES['failed: zones'], 'lab-a', 'vmbr0'), 'sdn')).toBe(true)
    // guests on a VNet go where its zone goes
    const lost = I({ carries: [chip('unknown', 'SDN: the list of zones could not be read (not permitted)', 'not_read')] })
    expect(Object.keys(CARRIED).filter((w) => mayCarry(lost, w))).toEqual(['guests', 'sdn'])
    // a named storage may be nothing but itself; what is not about one kind may be about each
    expect(mayCarry(I({ carries: [chip('unknown', 'storage nfs1: its server is a name, nas1', 'name')] }), 'backup')).toBe(false)
    for (const w of Object.keys(CARRIED)) expect(mayCarry(I({ carries: [chip('unknown', 'it may be eno9, which vmbr0 runs on', 'not_found')] }), w), w).toBe(true)
    expect(mayCarry(I(), 'unknown')).toBe(false)
  })
  it('offers what the answer has', () => {
    expect(carryOptions(ACME.nodes).map((o) => o.label)).toEqual(['Management', 'Corosync', 'Storage', 'Migration', 'Backup', 'Guests', 'Unknown'])
    expect(carryOptions(CASES.sdn.nodes).map((o) => o.label)).toContain('SDN')
    expect(carryOptions(CASES.sdn.nodes).at(-1)).toEqual({ value: 'unknown', label: 'Unknown' })
  })
})

describe('words', () => {
  it('a node that is offline, one that was not read and why, and one that was', () => {
    expect(nodeStatus(nodeOf(ACME, 'node1'))).toBeNull()
    expect(nodeStatus(nodeOf(ACME, 'node5'))).toEqual({ tone: 'bad', label: 'Offline', why: [] })
    expect(nodeStatus(nodeOf(CASES['failed: a node, cut off'], 'lab-a'))).toEqual({ tone: 'unknown', label: 'Unknown', why: ['could not be read: no answer'] })
    expect(nodeStatus(nodeOf(CASES['failed: a node, not permitted'], 'lab-a')).why).toEqual(['could not be read: Proxmox does not permit it'])
  })
  it('a value that is not set, one that is not known, and the others', () => {
    expect(fieldText('mtu', null)).toBe('not set')
    expect(fieldText('members', [])).toBe('none')
    for (const f of FIELDS) expect(fieldText(f, 'unknown'), f).toBe('unknown')
    expect(fieldText('addresses', ['10.20.0.21/24', 'fd00::1/64'])).toBe('10.20.0.21/24, fd00::1/64')
    expect(fieldText('vlan', { id: 40, raw_device: 'bond0' })).toBe('40 on bond0')
    expect(fieldText('vlan', { id: null, raw_device: 'bond0' })).toBe('unknown on bond0')
    expect(fieldText('vlan', at(CASES['a VLAN without its raw device'], 'lab-a', 'vlan40').vlan)).toBe('40 on unknown')
    expect(fieldText('vlan', { id: 7, raw_device: null })).toBe('7')  // the tag of a port of Open vSwitch
    expect([fieldText('type', 'OVSBridge'), fieldText('type', 'new-kind')]).toEqual(['OVS bridge', 'new-kind'])
    expect(fieldText('bond', { mode: 'active-backup', hash: null, primary: 'eno1' })).toBe('active-backup, primary eno1')
    expect(fieldText('bond', { mode: null, hash: null, primary: null })).toBe('unknown')
    expect([true, false, null].map((v) => fieldText('autostart', v))).toEqual(['yes', 'no', 'unknown'])
  })
  it('every part that the API can fail to read has words', () => {
    for (const d of EVERY) for (const e of d.errors) expect(partText(e.scope), e.scope).not.toBe(e.scope)
  })
})

describe('reading it, and the ways in', () => {
  const answer = (body) => createPveAdapter({ base: '/api/v1', quiet: true, fetch: async (url) => { expect(url).toBe('/api/v1/network'); return { ok: true, status: 200, type: 'basic', json: async () => body } } })
  it('an answer without its nodes was not read', async () => {
    expect(await answer({ data: ACME, fetched_at: 5, stale: true }).getNetwork()).toEqual({ ...ACME, at: 5, stale: true })
    for (const data of [null, {}, 'x']) await expect(answer({ data, fetched_at: 5, stale: false }).getNetwork()).rejects.toMatchObject({ kind: 'invalid' })
  })
  it('Ctrl K finds the node networks, and they belong to the cluster', () => {
    const index = buildIndex({ guests: [], nodes: [], storageConfig: [] })
    for (const q of ['interfaces', 'bridges', 'corosync', 'node networks']) expect(searchIndex(index, q)[0].to, q).toBe('/network/nodes')
    expect(searchIndex(index, 'firewall')[0].to).toBe('/network')
    expect(cp('/network/nodes?node=node3', 'acme-lab')).toBe('/c/acme-lab/network/nodes?node=node3')
  })
})
