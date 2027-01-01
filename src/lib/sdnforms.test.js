// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: what the SDN dialogs send, what they refuse themselves, and what they say of what is staged.
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it, vi } from 'vitest'
import { createPveAdapter, createSdnWriter } from '../data/pve'
import { lockLeft, outcomeOf, refusal, wordOf } from './netforms'
import { blocks, stopped, toWatch, viewOf } from './netwatch'
import { noDifference } from './sdn'
import { changesOf, editOf, factsOf, keepsText, keysOf, later, notRepresented, notShown, othersWait, passingWhy, appliedElsewhere, planOf, stagedRow, vnetsFor, zonesFor } from './sdnforms'

const root = join(dirname(fileURLToPath(import.meta.url)), '../..')
const ACME = JSON.parse(readFileSync(join(root, 'fixtures/clu-01-synthetic/sdn-acme-lab.json'), 'utf8')).sdn
const YES = { can: true, why: null, delete: true, delete_why: null }
/** The example cluster as the API answers it with sdn_config on. */
const D = { ...ACME, edit: { can: true, why: null, digest: 'd1' }, zones: ACME.zones.map((z) => ({ ...z, edit: YES })),
  vnets: ACME.vnets.map((v) => ({ ...v, edit: YES, subnets: v.subnets.map((s) => ({ ...s, edit: YES, id: `internal-${s.cidr.replace('/', '-')}` })) })) }
const zone = (name) => D.zones.find((z) => z.zone === name)
const vnet = (name) => D.vnets.find((v) => v.vnet === name)
const plan = (t, edits, d = D) => planOf(t, d, edits)
const create = (kind, edits, d) => plan({ op: 'create', kind }, edits, d)
const withZone = (more) => ({ ...D, zones: [...D.zones, { zone: 'odd', type: 'vlan', state: null, running: {}, pending: null, nodes: [], vnets: 0, edit: YES, ...more }] })

describe('what is sent', () => {
  it('a new zone: the closed shape of its type, whole, and no other key', () => {
    expect(create('zone', { id: 'lan', type: 'simple' }).body).toEqual({ digest: 'd1', id: 'lan', type: 'simple', values: { nodes: null, mtu: null } })
    expect(create('zone', { id: 'lan', type: 'vlan', bridge: ' vmbr0 ', peers: '10.20.0.1', tag: '5' }).body.values).toEqual({ bridge: 'vmbr0', nodes: null, mtu: null })
    expect(create('zone', { id: 'lan', type: 'qinq', bridge: 'vmbr0', tag: '200' }).body.values).toEqual({ bridge: 'vmbr0', tag: 200, vlan_protocol: null, nodes: null, mtu: null })
    expect(create('zone', { id: 'lan', type: 'vxlan', peers: '10.20.0.21,10.20.0.22 10.20.0.23', limited: true, nodes: ['node1', 'node2'], mtu: '1450' }).body.values).toEqual({ peers: ['10.20.0.21', '10.20.0.22', '10.20.0.23'], nodes: ['node1', 'node2'], mtu: 1450 })
  })
  it('a change: from what is staged, all values, no type and no name in the body', () => {
    const p = plan({ op: 'change', kind: 'vnet', id: 'voice' }, { alias: 'Phones 2' })
    expect(p.before).toEqual({ zone: 'office', tag: 21, alias: null, vlanaware: false, isolate_ports: false })
    expect(p.body).toEqual({ digest: 'd1', values: { zone: 'office', tag: 21, alias: 'Phones 2', vlanaware: false, isolate_ports: false } })
    expect(p.check).toEqual({ digest: 'd1', op: 'change', kind: 'vnet', id: 'voice', values: p.body.values })
    expect(p.at.id).toBe('voice')
    expect(plan({ op: 'change', kind: 'zone', id: 'tunnel' }, { mtu: '1400' }).body.values).toEqual({ peers: ['10.20.0.21', '10.20.0.22'], nodes: ['node1', 'node2'], mtu: 1400 }) // it is new and only waits
  })
  it('a subnet: Proxmox\'s name of it comes from the API and is never made here', () => {
    expect(create('subnet', { vnet: 'staff', cidr: '10.20.60.0/24', gateway: '10.20.60.1' })).toMatchObject({ missing: null, errors: {}, body: { digest: 'd1', values: { cidr: '10.20.60.0/24', gateway: '10.20.60.1', snat: false } }, at: { vnet: 'staff' } })
    expect(create('subnet', { vnet: 'staff', cidr: '10.20.60.0/24' }).check).toEqual({ digest: 'd1', op: 'create', kind: 'subnet', vnet: 'staff', values: { cidr: '10.20.60.0/24', gateway: null, snat: false } })
    const t = { op: 'change', kind: 'subnet', id: '10.20.50.0/24', vnet: 'apps' }
    expect(plan(t, { snat: false })).toMatchObject({ at: { id: 'internal-10.20.50.0-24', vnet: 'apps' }, body: { values: { cidr: '10.20.50.0/24', gateway: '10.20.50.1', snat: false } } })
    const without = { ...D, vnets: D.vnets.map((v) => ({ ...v, subnets: v.subnets.map(({ id: _, ...s }) => s) })) }
    for (const op of ['change', 'delete']) expect(plan({ ...t, op }, {}, without)).toMatchObject({ body: op === 'change' ? null : { digest: 'd1' }, check: null, gone: expect.stringContaining('did not say what') })
  })
  it('a deletion: the digest alone', () => {
    expect(plan({ op: 'delete', kind: 'zone', id: 'office' })).toMatchObject({ body: { digest: 'd1' }, check: { digest: 'd1', op: 'delete', kind: 'zone', id: 'office' } })
  })
  it('nothing when nothing is changed', () => { for (const [kind, id, v] of [['zone', 'office'], ['vnet', 'staff'], ['subnet', '10.20.50.0/24', 'apps']]) expect(plan({ op: 'change', kind, id, vnet: v }).missing).toBe('Nothing is changed.') })
})

describe('what is refused here', () => {
  it('"only these nodes" without one is never sent, for null means every node', () => {
    const p = plan({ op: 'change', kind: 'zone', id: 'office' }, { nodes: [] })
    expect(p.missing).toBe('Choose at least one node, or all nodes.')
    expect(p.body.values.nodes).toEqual([])
    expect(plan({ op: 'change', kind: 'zone', id: 'office' }, { limited: false }).body.values.nodes).toBeNull()
  })
  it.each([
    ['zone', { id: 'a' }, 'id'], ['zone', { id: '1ab' }, 'id'], ['zone', { id: 'waytoolong' }, 'id'], ['zone', { id: 'a-b' }, 'id'], ['zone', { id: 'ab', mtu: '900' }, 'mtu'], ['zone', { id: 'ab', mtu: '1.5' }, 'mtu'],
    ['zone', { id: 'ab', type: 'qinq', bridge: 'vmbr0', tag: '1' }, 'tag'], ['zone', { id: 'ab', type: 'vxlan', peers: 'node1, node2' }, 'peers'],
    ['vnet', { id: 'ab', zone: 'office', tag: '4095' }, 'tag'], ['vnet', { id: 'ab', zone: 'tunnel', tag: '16777216' }, 'tag'], ['vnet', { id: 'ab', zone: 'internal', alias: 'a "quote"' }, 'alias'], ['vnet', { id: 'ab', zone: 'internal', alias: 'a\nb' }, 'alias'],
    ['subnet', { vnet: 'apps', cidr: '10.20.60.0' }, 'cidr'], ['subnet', { vnet: 'apps', cidr: '10.20.60.0/33' }, 'cidr'], ['subnet', { vnet: 'apps', cidr: '10.20.60.0/24', gateway: 'gw' }, 'gateway'],
    ['subnet', { vnet: 'apps', cidr: '10.20.60.0/24', snat: true }, 'snat'], ['subnet', { vnet: 'staff', cidr: '10.20.60.0/24', gateway: '10.20.60.1', snat: true }, 'snat'],
  ])('%s %j', (kind, edits, field) => { expect(Object.keys(create(kind, edits).errors)).toEqual([field]) })
  it.each([['zone', {}, 'Enter a name.'], ['zone', { id: 'ab', type: 'vlan' }, 'Enter the bridge.'], ['zone', { id: 'ab', type: 'vxlan', peers: '10.20.0.21' }, 'Enter at least two peers.'], ['vnet', { id: 'ab' }, 'Choose a zone.'],
    ['vnet', { id: 'ab', zone: 'office' }, 'Enter the tag.'], ['subnet', {}, 'Choose a VNet.'], ['subnet', { vnet: 'apps' }, 'Enter the network.']])('%s %j: %s', (kind, edits, say) => { expect(create(kind, edits).missing).toBe(say) })
  it('a VNet in a simple zone has no tag, whatever was typed before the zone was chosen', () => { expect(create('vnet', { id: 'ab', zone: 'internal', tag: '20' }).body.values.tag).toBeNull() })
  it('what the page did not read, or what is not there any more', () => {
    expect(create('zone', { id: 'ab' }, { ...D, edit: { can: true, why: null, digest: null } }).gone).toBeTruthy()
    expect(create('zone', { id: 'ab' }, { ...D, vnets: null }).gone).toBe('The zones and VNets could not be read.')
    expect(plan({ op: 'change', kind: 'zone', id: 'nothere' }).gone).toBe('nothere is not there any more.')
    expect(plan({ op: 'change', kind: 'vnet', id: 'visitor' }).gone).toContain('it is deleted, not applied')
    expect(plan({ op: 'delete', kind: 'vnet', id: 'visitor' }).gone).toContain('is deleted already')
    expect(plan({ op: 'change', kind: 'zone', id: 'odd' }, {}, { ...withZone({}), zones: [...withZone({}).zones, zone('office'), { ...zone('office') }] }).gone).toBeTruthy()
    expect(plan({ op: 'delete', kind: 'zone', id: 'office' }, {}, { ...D, zones: [...D.zones, zone('office')] }).gone).toContain('more than once')
  })
})

describe('an object that the form cannot hold is read only, with the reason', () => {
  const no = (more) => notRepresented(D, { zone: 'odd', type: 'vlan', state: null, running: { bridge: 'vmbr0' }, pending: null, ...more }, 'zone')
  it('zones', () => {
    expect(no({})).toBeNull()
    expect(no({ type: 'evpn' })).toBe('EVPN zones are read only here')
    expect(no({ type: 'unknown' })).toBe('its value of Type is not known')
    expect(no({ running: { bridge: 'vmbr0', nodes: 'unknown' } })).toBe('its value of Nodes is not known')
    expect(no({ running: { bridge: 'vmbr0', nodes: [] } })).toBe('its value of Nodes is not known')
    expect(no({ running: { bridge: 'vmbr0', mtu: 'unknown' } })).toBe('its value of MTU is not known')
    expect(no({ running: {} })).toBe('its value of Bridge is not known')
    expect(no({ state: 'odd' })).toBe('what waits for it is not known')
    expect(no({ running: { bridge: 'vmbr0', dhcp: 'dnsmasq', other: ['x'] } })).toBeNull() // these stay as they are and are named by the API
  })
  it('VNets by their zone', () => {
    const v = (running, d = D) => notRepresented(d, { vnet: 'ab', state: null, running, pending: null }, 'vnet')
    expect(v({ zone: 'office', tag: 5 })).toBeNull()
    expect(v({ zone: 'office' })).toBe('its value of Tag is not known')
    expect(v({ zone: 'internal', tag: 5 })).toBe('its value of Tag is not known')
    expect(v({ zone: 'odd' }, withZone({ type: 'evpn' }))).toBe('EVPN zones are read only here')
    expect(v({ zone: 'gone' })).toBe('its zone gone is not known')
    expect(v({ zone: 'internal', vlanaware: 'unknown' })).toBe('its value of VLAN-aware is not known')
  })
  it('only a yes of the API is one', () => {
    expect(editOf(D, zone('office'), 'zone')).toEqual({ why: null, deleteWhy: null })
    expect(editOf(D, { ...zone('office'), edit: undefined }, 'zone')).toEqual({ why: 'Overvisor did not say whether it can be changed', deleteWhy: 'Overvisor did not say whether it can be deleted' })
    expect(editOf(D, vnet('visitor'), 'vnet').deleteWhy).toBe('It is deleted already, not applied.')
  })
  it('a node that is off: why nothing can be changed, which is not that SDN is read only here', () => {
    const d = (code, can = false) => ({ ...D, edit: { can, code, why: `Why: ${code}.`, digest: 'd1' } })
    for (const c of ['node_offline', 'no_quorum', 'partial', 'busy']) expect(passingWhy(d(c))).toBe(`Why: ${c}.`)
    expect(passingWhy(d('locked'))).toBe('Overvisor still holds Proxmox\'s lock on SDN') // the rest stands above the tables
    for (const x of [d('off'), d('writes_not_configured'), d('read_only'), d('something_new'), d(null), d(null, true), { ...D, edit: { ...d('partial').edit, digest: null } }, { ...D, edit: undefined }]) expect(passingWhy(x)).toBeNull()
  })
  it('applied from Proxmox only: where changing SDN is not set up, and not after a read that failed', () => {
    const d = (edit) => ({ ...D, edit })
    for (const e of [undefined, null, { can: false, code: 'off' }, { can: false, code: 'writes_not_configured' }, { can: false, code: 'no_own_token' }]) expect(appliedElsewhere(d(e))).toBe(true)
    for (const e of [{ can: true, code: null }, ...['partial', 'node_offline', 'busy', 'locked', null, 'something_new'].map((code) => ({ can: false, code }))]) expect(appliedElsewhere(d(e))).toBe(false)
  })
  it('a new VNet or subnet can only be where it could be changed', () => {
    const d = withZone({ type: 'evpn' })
    expect(zonesFor(d)).toEqual(['dmz', 'internal', 'lab', 'office', 'tunnel'])
    expect(vnetsFor(d)).toEqual(['apps', 'bench', 'print', 'staff', 'voice'])
  })
  it('an alias: letters without accents, as the API takes them', () => {
    const errors = (alias) => create('vnet', { id: 'ab', zone: 'office', tag: '5', alias }).errors
    expect(errors('Floor 2 (west), A/B: x@y')).toEqual({})
    for (const a of ['Büro', 'a`b', 'x{y}']) expect(errors(a)).toHaveProperty('alias')
  })
  it('later: what is taken away is gone, what is deleted is what ran', () => {
    expect(later(zone('dmz'), 'zone')).not.toHaveProperty('nodes')
    expect(later(vnet('voice'), 'vnet')).toEqual({ zone: 'office', tag: 21 })
  })
})

describe('what is staged', () => {
  const N = (node, more = {}) => ({ node, read: true, interfaces: null, changes: false, not_shown: [], ...more })
  const s = { objects: [{ kind: 'zone', id: 'a', state: 'new', before: {}, after: {} }], nodes: ACME.nodes.map((n) => N(n.node)), recovery: [] }
  it('a row for each object: every node is said, not a dash', () => {
    expect(factsOf('zone', { nodes: ['node3'], mtu: null }, { nodes: null, mtu: null })).toEqual([{ key: 'nodes', label: 'Nodes', before: 'node3', after: 'all nodes' }])
    expect(stagedRow({ kind: 'subnet', id: 'internal-10.20.51.0-24', vnet: 'apps', state: 'new', before: {}, after: { cidr: '10.20.51.0/24', gateway: '10.20.51.1', snat: false } })).toMatchObject({ key: 'subnet/apps/internal-10.20.51.0-24', kind: 'Subnet', id: '10.20.51.0/24', status: { tone: 'warn', label: 'New' } })
    expect(stagedRow({ kind: 'something', id: 'x', state: 'odd', before: null, after: null })).toMatchObject({ kind: 'something', status: { tone: 'unknown' }, facts: [] })
  })
  it('a zone has its type, also when only that is another one; a subnet has its VNet', () => {
    const o = { kind: 'zone', id: 'lab', state: 'changed' }
    expect(stagedRow({ ...o, before: { type: 'simple', nodes: null }, after: { type: 'vlan', bridge: 'vmbr1', nodes: null } }).facts).toEqual([{ key: 'type', label: 'Type', before: 'Simple', after: 'VLAN' }, { key: 'bridge', label: 'Bridge', before: null, after: 'vmbr1' }])
    expect(stagedRow({ ...o, state: 'new', before: {}, after: { type: 'qinq' } }).facts).toEqual([{ key: 'type', label: 'Type', before: null, after: 'QinQ' }])
    expect(stagedRow({ ...o, before: { type: 'simple', mtu: 1400 }, after: { type: 'simple', mtu: 1450 } }).facts.map((f) => f.key)).toEqual(['mtu'])
    expect(stagedRow({ kind: 'subnet', id: 'x', vnet: 'apps', state: 'new', before: {}, after: {} }).of).toBe('of VNet apps')
    expect(stagedRow({ kind: 'vnet', id: 'x', vnet: null, state: 'new', before: {}, after: {} }).of).toBeNull()
  })
  it('a node: changes, none, or not known. What says two things is not known', () => {
    expect(changesOf(N('a', { interfaces: '+x', changes: true }))).toBe(true)
    expect(changesOf(N('a', { changes: true, not_shown: ['apps gets the address 10.20.51.1/24.'] }))).toBe(true)
    expect(changesOf(N('a'))).toBe(false)
    for (const n of [N('a', { changes: true }), N('a', { interfaces: '+x' }), N('a', { not_shown: ['x'] }), N('a', { changes: undefined }), undefined]) expect(changesOf(n)).toBeNull()
  })
  it('a node whose dry run was not read is "not known", also when the API says of it that nothing changes', () => {
    for (const read of [false, undefined, null]) { expect(changesOf(N('a', { read }))).toBeNull(); expect(changesOf(N('a', { read, changes: true, not_shown: ['x'] }))).toBeNull() }
    expect(notShown({ ...s, nodes: s.nodes.map((n) => ({ ...n, read: !['node1', 'node5'].includes(n.node) })) }, D)).toBe('The dry run could not be read: node1, node5.')
  })
  it('a dry run that has only its head says that nothing changes', () => {
    expect(noDifference(null)).toBe(true)
    expect(noDifference('--- /etc/network/interfaces.d/sdn\t2026-12-27\n+++ /proc/1234/fd/6\t2026-12-27\n')).toBe(true)
    expect(noDifference('--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y')).toBe(false)
  })
  it('nothing is applied that the dialog cannot show in full: every node, and the steps of each that changes', () => {
    expect(notShown(s, D)).toBeNull()
    expect(notShown({ ...s, nodes: s.nodes.slice(1) }, D)).toBe('The dry run could not be read: node1.')
    expect(notShown({ ...s, nodes: undefined }, D)).toContain('node5')
    expect(notShown({ ...s, objects: [] }, D)).toBe('Overvisor did not say what waits.')
    const nodes = [N('node1', { interfaces: '+x', changes: true }), ...s.nodes.slice(1)]
    expect(notShown({ ...s, nodes }, D)).toBe('Overvisor sent no recovery steps for node1.')
    expect(notShown({ ...s, nodes, recovery: [{ node: 'node1', steps: [{ text: 'x' }] }] }, D)).toBeNull()
  })
  it('what waits and is not shown here keeps a rollback too; an EVPN zone that only runs does not', () => {
    expect(othersWait(D)).toBe(true) // a controller
    const d = { ...D, other_pending: [] }
    expect(othersWait(d)).toBe(false)
    expect(othersWait({ ...withZone({ type: 'evpn' }), other_pending: [] })).toBe(false)
    expect(othersWait({ ...withZone({ type: 'evpn', state: 'new', running: null, pending: {} }), other_pending: [] })).toBe(true)
    expect(othersWait({ ...withZone({ type: 'evpn' }), other_pending: [], vnets: [{ vnet: 'x', state: 'new', running: null, pending: { zone: 'odd' }, subnets: [] }] })).toBe(true)
  })
  it('what waits on an object and is not shown is named, also when nothing else of it differs', () => {
    const o = { kind: 'zone', id: 'a', state: 'changed', before: { nodes: null, mtu: null }, after: { nodes: null, mtu: null } }
    expect(stagedRow({ ...o, also: ['dhcp', 'dnszone'] })).toMatchObject({ facts: [], also: 'DHCP, DNS zone' })
    expect(stagedRow({ kind: 'subnet', id: 'x', state: 'changed', before: {}, after: {}, also: ['dhcp-range'] }).also).toBe('DHCP range')
    for (const also of [[], undefined, null]) expect(stagedRow({ ...o, also }).also).toBeNull()
  })
  it('the settings that stay', () => { expect(keepsText('zone', ['dhcp', 'vxlan-port'])).toBe('DHCP, vxlan-port'); expect(keepsText('subnet', ['dhcp-range'])).toBe('DHCP range'); expect(keepsText('zone', [])).toBeNull(); expect(keepsText('zone', undefined)).toBeNull() })
  it('the shapes are those of the contract', () => {
    expect(['simple', 'vlan', 'qinq', 'vxlan'].map((t) => keysOf('zone', t))).toEqual([['nodes', 'mtu'], ['bridge', 'nodes', 'mtu'], ['bridge', 'tag', 'vlan_protocol', 'nodes', 'mtu'], ['peers', 'nodes', 'mtu']])
    expect(keysOf('vnet')).toEqual(['zone', 'tag', 'alias', 'vlanaware', 'isolate_ports'])
    expect(keysOf('subnet')).toEqual(['cidr', 'gateway', 'snat'])
  })
})

describe('the answers', () => {
  it('a word for every code of api/README.md', () => {
    for (const c of ['tag_taken', 'bridge_protocol', 'address_taken', 'address_pulls', 'carries', 'no_bridge', 'in_use', 'tagged_guests', 'mtu', 'exists', 'read_only', 'not_possible', 'console_guest', 'partial', 'node_offline', 'no_quorum', 'not_offered', 'node_staged',
      'not_understood', 'hidden', 'ha', 'moving', 'nothing', 'busy', 'guests', 'forwarding', 'not_a_peer', 'zone_error', 'not_in_dry_run', 'console_guest_unknown', 'migration', 'comes_up', 'other_nodes', 'locked', 'lock_unknown', 'sdn_config_off', 'sdn_privilege']) expect(wordOf(c), c).toBeTruthy()
  })
  // the codes as the API's files have them: what nobody has given a word yet fails here
  const api = (f) => readFileSync(join(root, 'api/app', f), 'utf8')
  const found = (files, ...res) => [...new Set(files.flatMap((f) => res.flatMap((re) => [...api(f).matchAll(re)].map((m) => m[1]))))]
  it('that the API can put into a row of refused or warnings', () => {
    const codes = found(['sdnguard.py', 'sdnwrite.py', 'sdnmodel.py', 'netreads.py', 'netguard.py'], /\brow\(\s*"([a-z_]+)"/g, /\bno\("([a-z_]+)"/g)
    expect(codes.length).toBeGreaterThan(35)
    expect(['tag_taken', 'bridge_protocol', 'not_a_peer', 'not_in_dry_run', 'node_staged', 'exists', 'read_only', 'ha', 'busy'].filter((c) => !codes.includes(c))).toEqual([])
    expect(codes.filter((c) => !wordOf(c))).toEqual([])
  })
  it('that the API can answer an error with, on the routes of SDN and of the watch', () => {
    const own = found(['sdnwrite.py', 'netreads.py', 'netwrite.py', 'netwatch.py'], /WriteRefused\(\s*\d+,\s*"([a-z_]+)"/g)
    expect(['changed', 'locked', 'lock_unknown', 'state_failed', 'staged_differs', 'busy', 'not_waiting', 'confirm_mismatch', 'sdn_config_off', 'sdn_privilege', 'writes_not_configured', 'no_own_token'].filter((c) => !own.includes(c))).toEqual([])
    const general = found(['main.py', 'writes.py'], /"error": "([a-z_]+)"/g)
    expect(['pve_refused', 'write_uncertain', 'audit_failed', 'cluster_unreachable', 'pve_error', 'pve_unauthorized', 'unauthenticated', 'forbidden', 'pve_signin', 'pve_forbidden'].filter((c) => !general.includes(c))).toEqual([])
    // `refused` has its rows, each with a word of its own; the others are of other routes: a container, an upload, the start of the API
    const not = ['refused', 'container_no_answer', 'too_large', 'length_required', 'duplicate_cluster']
    expect([...own, ...general].filter((c) => !wordOf(c) && !not.includes(c))).toEqual([])
    // those of a sign-in that is needed first, and Proxmox's own: the API's sentence follows the word, and nothing was changed
    const { refused_no_signin: ask, refused_by_proxmox: no } = JSON.parse(readFileSync(join(root, 'api/tests/personpve.changes.example.json'), 'utf8'))
    const { sign_in_again: fresh, unusable } = JSON.parse(readFileSync(join(root, 'api/tests/freshsignin.example.json'), 'utf8')).change_refused
    for (const [{ status, body }, word] of [[ask, 'Sign-in to Proxmox needed'], [no, 'Your Proxmox account may not'], [fresh, 'Fresh sign-in needed'], [unusable, 'Fresh sign-in not set up']]) {
      const e = Object.assign(new Error(body.detail), { code: body.error, status, body })
      expect([wordOf(body.error), refusal(e), outcomeOf(e)]).toEqual([word, [{ code: body.error, text: body.detail }], 'no'])
    }
  })
  it('a lock that Overvisor still holds: from any answer, with the command, and never made up', () => {
    expect(lockLeft({ ok: true, lock_left: 'Not released.', lock_command: 'pvesh x' })).toEqual({ text: 'Not released.', command: 'pvesh x' })
    expect(lockLeft({ lock_left: 'Not released. On a console: pvesh x', lock_command: 'pvesh x' }).command).toBeNull() // it is in the text
    expect(lockLeft({ error: 'write_uncertain', lock_left: 'Not released.' })).toEqual({ text: 'Not released.', command: null })
    for (const x of [null, undefined, {}, { lock_left: null, lock_command: null }, { lock_left: '' }, { lock_left: true }]) expect(lockLeft(x)).toBeNull()
  })
  it('the codes that came later have a word', () => { for (const c of ['snat_off', 'way_silent', 'also_waits', 'has_already']) expect(wordOf(c), c).toBeTruthy() })
  it('a lock that nobody can release but at the console: with the command, once', () => {
    const e = (code, status, body) => Object.assign(new Error('x'), { code, status, body: { detail: 'Held.', ...body } })
    expect(refusal(e('locked', 409, { command: 'pvesh delete /x' }))).toEqual([{ code: 'locked', text: 'Held.', command: 'pvesh delete /x' }])
    expect(refusal(e('sdn_privilege', 403, { detail: 'Run: scripts/x', command: 'scripts/x' }))).toEqual([{ code: 'sdn_privilege', text: 'Run: scripts/x' }])
    expect(['locked', 'sdn_config_off', 'sdn_privilege', 'no_own_token'].map((c) => outcomeOf(e(c, 409)))).toEqual(['no', 'no', 'no', 'no'])
    expect([wordOf('no_own_token'), refusal(e('no_own_token', 409, {}))]).toEqual(['Overvisor\'s own token needed', [{ code: 'no_own_token', text: 'Held.' }]])
    expect(outcomeOf(e('lock_unknown', 504))).toBe('no') // nothing was changed: only the lock is not known
    expect(outcomeOf(e('write_uncertain', 504))).toBe('unknown')
  })
})

describe('the watch of an apply of SDN', () => {
  const T = Date.UTC(2026, 9, 5, 14, 2, 11) / 1000
  const REC = [{ node: 'node1', steps: [{ text: 'Load it.', command: 'ifreload -a', lines: null }] }, { node: 'node2', steps: [{ text: 'Load it.', command: 'ifreload -a', lines: null }] }]
  const W = (state, more = {}) => toWatch({ kind: 'sdn', node: null, nodes: ['node1', 'node2'], silent: [], state, started: T - 60, since: T, by: 'admin@acme.example', detail: null, recovery: REC, ...more })
  const seen = (watch, more = {}) => viewOf({ watch, at: T + 5, failures: 0, error: null, pending: null, ...more })
  it('says SDN, never "null", in every state and when nothing answers', () => {
    const states = ['running', 'no_answer', 'applied', 'failed', 'ended', 'something']
    const all = [...states.map((s) => seen(W(s))), ...states.slice(0, 3).map((s) => seen(W(s), { failures: 2, error: new Error('x') })), seen(null, { pending: { kind: 'sdn', op: 'apply', what: 'x', node: null, recoveries: REC, lost: true } })]
    for (const v of all) { expect(v).toMatchObject({ kind: 'sdn', node: null, recoveries: REC }); expect(JSON.stringify(v.status)).not.toMatch(/null|undefined/) }
    expect(all[0].status.label).toBe('Applying: SDN')
  })
  it('names the nodes that do not answer, and can be given up only then', () => {
    expect(seen(W('no_answer', { silent: ['node2', 'node4'] }))).toMatchObject({ endable: true, urgent: true, status: { tone: 'bad', why: ['node2, node4 have not answered since the apply at 14:01:11 UTC.'] } })
    expect(seen(W('no_answer', { silent: ['node2'] })).status.why[0]).toContain('node2 has not answered')
    expect(seen(W('no_answer', { silent: undefined })).status.why[0]).toContain('Not every node has answered') // the answer does not say which
    expect(seen(W('ended')).status.why[0]).toBe(stopped(null))
  })
  it('says who is silent now, and not who was when it began: the API\'s text has the names of that moment', () => {
    const detail = 'node1, node2 do not answer by every way that did before.'
    const one = seen(W('no_answer', { silent: ['node2'], detail }))
    expect(one.status.why.join(' ')).toContain('node2 has not answered')
    expect(one.status.why.join(' ')).toContain('on the node\'s own console')
    expect(one.status.why.join(' ')).not.toContain('node1')
    // all are back, and the watch has not ended: nobody has to repair anything, and nobody has to be given up
    expect(seen(W('no_answer', { silent: [], detail }))).toMatchObject({ urgent: false, endable: false, closable: false, recoveries: REC, status: { tone: 'warn', label: 'Not checked to the end: SDN', why: ['Every node answers again. Overvisor still checks.', 'Since 14:01:11 UTC.'] } })
    expect(seen(W('no_answer', { silent: undefined, detail })).status.why).toContain(detail)
  })
  it('keeps every change back while it runs', () => {
    for (const s of ['running', 'no_answer', 'something']) expect(blocks({ watch: W(s), pending: null })).toBe('Waiting for every node after an apply of SDN')
    for (const s of ['applied', 'failed', 'ended']) expect(blocks({ watch: W(s), pending: null })).toBeNull()
    expect(blocks({ watch: null, pending: { kind: 'sdn', node: null } })).toBe('Waiting for every node after an apply of SDN')
  })
  it('a list of steps that makes no sense is none', () => { expect(seen(W('running', { recovery: [{ text: 'x' }, null, { node: 'a', steps: [] }] })).recoveries).toEqual([]) })
})

describe('the writer', () => {
  it('sends nothing for a name that is none', async () => {
    const fetch = vi.fn()
    const w = createSdnWriter({ base: '/b', fetch })
    for (const go of [() => w.write('change', 'zone', { id: '../x' }, {}), () => w.write('delete', 'vnet', { id: 'waytoolong' }, {}), () => w.write('create', 'subnet', { vnet: '' }, {}), () => w.write('delete', 'subnet', { vnet: 'ab', id: 'ab-10.20.60.0/24' }, {}),
      () => w.write('drop', 'zone', { id: 'ab' }, {}), () => w.write('change', 'controller', { id: 'ab' }, {})]) await expect(go()).rejects.toThrow()
    expect(fetch).not.toHaveBeenCalled()
  })
  it('an answer about what is staged without its digest was not read', async () => {
    const read = (body) => createPveAdapter({ fetch: async () => new Response(JSON.stringify(body)), report: () => {} }).getSdnStaged()
    expect(await read({ digest: 'd', nothing: true })).toEqual({ digest: 'd', nothing: true })
    await expect(read({ data: {} })).rejects.toMatchObject({ kind: 'invalid' })
  })
})
