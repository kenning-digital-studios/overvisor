// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: what the dialogs of Network, Nodes send, what they refuse to send, and what they say of an answer.
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it, vi } from 'vitest'
import { createNetworkWriter, createPveAdapter } from '../data/pve'
import { OpsError } from '../data/ops'
import { KEYS, checkAnswer, editOf, facts, fieldErrors, formOf, freeName, inShort, nodeEdit, notRepresented, outcomeOf, pickable, planOf, problems, refusal, valuesOf, WORDS, wordOf } from './netforms'

const ACME = JSON.parse(readFileSync(fileURLToPath(new URL('../../fixtures/clu-01-synthetic/network-acme-lab.json', import.meta.url)), 'utf8'))
const I = (over = {}) => ({ iface: 'ens2f0', type: 'eth', active: true, autostart: true, addresses: [], gateway: null, gateway6: null, mtu: null, members: [], on: [], vlan: null, vlan_aware: null, vids: null,
  bond: null, sdn: false, comment: null, staged: null, running: null, carries: [], edit: { can: true, why: null, delete: false, delete_why: 'a network card is not deleted' }, ...over })
const N = (interfaces, over = {}) => ({ node: 'node4', state: 'ok', error: null, pending: null, interfaces, edit: { can: true, why: null, digest: 'd1' }, ...over })
const gate = { allowed: true, reason: null }

describe('a change is sent whole', () => {
  it('every present value again, each in its own closed shape', () => {
    const vlan = I({ iface: 'bond1.60', type: 'vlan', vlan: { id: 60, raw_device: 'bond1' }, addresses: ['10.20.60.24/24', '2001:db8:60::24/64'], mtu: 9000, comment: 'Lab' })
    expect(valuesOf('vlan', formOf('vlan', vlan))).toEqual({ raw_device: 'bond1', id: 60, mtu: 9000, autostart: true, comment: 'Lab', cidr: '10.20.60.24/24', cidr6: '2001:db8:60::24/64' })
    const bridge = I({ iface: 'vmbr2', type: 'bridge', members: ['ens3f0'], vlan_aware: true, vids: '10 20', autostart: false })
    expect(valuesOf('bridge', formOf('bridge', bridge))).toEqual({ ports: ['ens3f0'], vlan_aware: true, vids: '10 20', mtu: null, autostart: false, comment: null, cidr: null, cidr6: null })
    const bond = I({ iface: 'bond1', type: 'bond', members: ['ens4f0', 'ens4f1'], bond: { mode: 'active-backup', hash: null, primary: 'ens4f0' } })
    expect(valuesOf('bond', formOf('bond', bond))).toEqual({ slaves: ['ens4f0', 'ens4f1'], mode: 'active-backup', hash: null, primary: 'ens4f0', mtu: null, autostart: true, comment: null, cidr: null, cidr6: null })
    expect(valuesOf('eth', formOf('eth', I({ mtu: 9000 })))).toEqual({ mtu: 9000, autostart: true, comment: null })
  })
  it('every interface of the example cluster comes back as it was read', () => {
    let seen = 0
    for (const n of ACME.nodes) for (const i of n.interfaces) {
      if (notRepresented(i)) continue
      seen++
      const v = valuesOf(i.type, formOf(i.type, i))
      expect(Object.keys(v).sort()).toEqual([...KEYS[i.type]].sort())
      expect(v.mtu).toBe(i.mtu)
      expect(v.comment).toBe(i.comment)
      if (i.type !== 'eth') expect([v.cidr, v.cidr6].filter(Boolean)).toEqual(i.addresses)
    }
    expect(seen).toBeGreaterThan(20)
  })
  it('a value that goes with another one goes: VLANs without VLAN-aware, hash and primary without their mode or slave', () => {
    expect(valuesOf('bridge', { ...formOf('bridge'), vids: '2-10', vlan_aware: false }).vids).toBeNull()
    const f = { ...formOf('bond'), slaves: ['a', 'b'], hash: 'layer3+4', primary: 'a' }
    expect(valuesOf('bond', { ...f, mode: '802.3ad' })).toMatchObject({ hash: 'layer3+4', primary: null })
    expect(valuesOf('bond', { ...f, mode: 'active-backup' })).toMatchObject({ hash: null, primary: 'a' })
    expect(valuesOf('bond', { ...f, mode: 'active-backup', slaves: ['b'] }).primary).toBeNull()
  })
})

describe('what the page cannot tell, it does not send', () => {
  it.each([['an address that is not known', { addresses: 'unknown' }], ['an MTU that is not known', { mtu: 'unknown' }], ['two addresses of one kind', { addresses: ['10.20.1.1/24', '10.20.2.1/24'] }], ['an address without its prefix', { addresses: ['10.20.1.1'] }],
    ['a gateway', { gateway: '10.20.0.1' }], ['a gateway of IPv6', { gateway6: 'unknown' }], ['members that are not known', { type: 'bridge', members: 'unknown' }], ['a VLAN without its card', { type: 'vlan', vlan: { id: 5, raw_device: 'unknown' } }],
    ['a bond without its mode', { type: 'bond', members: ['a'], bond: { mode: 'unknown', hash: null, primary: null } }], ['another type', { type: 'OVSBridge' }], ['a card with an address', { addresses: ['10.20.1.1/24'] }],
    ['VLANs that have no effect', { type: 'bridge', vlan_aware: false, vids: '2-10' }], ['a hash that has no effect', { type: 'bond', members: ['a'], bond: { mode: 'active-backup', hash: 'layer2', primary: null } }], ['a primary that is no slave', { type: 'bond', members: ['a'], bond: { mode: 'active-backup', hash: null, primary: 'b' } }],
    ['whether it starts with the node', { autostart: 'unknown' }]])('%s', (_what, over) => {
    const i = I(over)
    expect(notRepresented(i)).toBeTruthy()
    expect(editOf(i).why).toBeTruthy()
  })
  it('an interface or a node of which the API does not say that it can be changed cannot be', () => {
    expect(editOf(I({ edit: undefined }))).toEqual({ why: 'Overvisor did not say whether it can be changed', deleteWhy: 'Overvisor did not say whether it can be deleted' })
    expect(editOf(I({ edit: { can: 'yes', delete: 1 } })).why).toBeTruthy()
    expect(editOf(I({ edit: { can: false, why: 'carries management', delete: false, delete_why: 'carries management' } }))).toEqual({ why: 'carries management', deleteWhy: 'carries management' })
    expect(editOf(I())).toEqual({ why: null, deleteWhy: 'a network card is not deleted' })
  })
  it('a node: read only with the reason, nothing at all from an API that says nothing, and never without a digest', () => {
    expect(nodeEdit(N([], { edit: undefined }), gate)).toEqual({ can: false, why: null })
    expect(nodeEdit(N([]), gate)).toEqual({ can: true, why: null })
    expect(nodeEdit(N([]), { allowed: false, reason: 'Needs overvisor-admins' })).toEqual({ can: false, why: 'Needs overvisor-admins' })
    expect(nodeEdit(N([], { edit: { can: false, why: 'node_config is off', digest: null } }), { allowed: false, reason: 'Needs overvisor-admins' })).toEqual({ can: false, why: 'node_config is off' })
    expect(nodeEdit(N([], { edit: { can: true, why: null, digest: null } }), gate).can).toBe(false)
    expect(nodeEdit(N([], { state: 'offline' }), gate)).toEqual({ can: false, why: null })
  })
})

describe('values that are wrong before anybody is asked', () => {
  const p = (type, over, name) => problems(type, { ...formOf(type), ...over }, name)
  it('missing ones are a reason, wrong ones stand at their field', () => {
    expect(p('vlan', {}).missing).toBe('Choose what the VLAN is on.')
    expect(p('vlan', { raw_device: 'ens2f0' }).missing).toBe('Enter the VLAN\'s number.')
    expect(p('vlan', { raw_device: 'ens2f0', id: '4095' }).errors).toEqual({ id: 'a number from 1 to 4094' })
    expect(p('vlan', { raw_device: 'enp129s0f0np0', id: '4000' }).errors.id).toBe('the name enp129s0f0np0.4000 is longer than 15 characters')
    expect(p('bond', { iface: 'bond2' }).missing).toBe('Choose at least one slave.')
    expect(p('bridge', { iface: 'br0' }).errors).toEqual({ iface: 'vmbr and a number from 0 to 4094' })
    expect(p('bond', { iface: 'bond100', slaves: ['a'] }).errors).toEqual({ iface: 'bond and a number from 0 to 99' })
    expect(p('bridge', { iface: 'vmbr01' }).errors.iface).toBeTruthy()
    expect(p('eth', { mtu: '1279' }).errors).toEqual({ mtu: 'a number from 1280 to 65520' })
    expect(p('eth', { mtu: '15e2' }).errors.mtu).toBeTruthy()
    expect(p('eth', { mtu: '1500' })).toEqual({ missing: null, errors: {} })
    expect(p('bridge', { iface: 'vmbr4' })).toEqual({ missing: null, errors: {} })
  })
  it.each(['a <% b', 'a ${x}', '#x', 'a\nb', 'x'.repeat(201), 'a\u0007b'])('the comment %j', (comment) => { expect(p('eth', { comment }).errors.comment).toBeTruthy() })
  it('the next free name', () => {
    expect(freeName('bridge', N([I({ iface: 'vmbr0' }), I({ iface: 'vmbr2' })]))).toBe('vmbr1')
    expect(freeName('bond', N([]))).toBe('bond0')
  })
})

describe('what can be a member', () => {
  const n = N([I(), I({ iface: 'ens3f0', on: ['vmbr2'] }), I({ iface: 'bond1', type: 'bond' }), I({ iface: 'vmbr2', type: 'bridge', members: ['ens3f0', 'tap9'] }), I({ iface: 'eno1', carries: [{ what: 'corosync', detail: 'x', via: [], after: false }] }), I({ iface: 'eno2', addresses: 'unknown' }),
    I({ iface: 'ens4f0' }), I({ iface: 'ens4f0.5', type: 'vlan', vlan: { id: 5, raw_device: 'ens4f0' } })])
  it('a bridge takes cards, bonds and VLANs, a bond cards; one that is busy says why', () => {
    expect(pickable('bridge', n).map((x) => [x.iface, x.why])).toEqual([['ens2f0', null], ['ens3f0', 'part of vmbr2'], ['bond1', null], ['eno1', 'carries Corosync'], ['eno2', 'has an address'], ['ens4f0', 'VLAN on it: ens4f0.5'], ['ens4f0.5', null]])
    for (const x of ['bond1', 'ens4f0.5']) expect(pickable('bond', n).map((y) => y.iface)).not.toContain(x)
  })
  it('a VLAN has the conditions of a card, and none that stands on the bridge itself can be its port', () => {
    const v = (iface, raw_device, more = {}) => I({ iface, type: 'vlan', vlan: { id: 5, raw_device }, ...more })
    const vmbr = I({ iface: 'vmbr2', type: 'bridge', members: ['ens3f0'] })
    const m = N([I(), vmbr, v('vmbr2.5', 'vmbr2'), v('ens2f0.5', 'ens2f0', { addresses: ['10.20.5.1/24'] }), v('ens2f0.6', 'ens2f0', { on: ['vmbr3'] }), v('ens2f0.7', 'ens2f0', { staged: 'removed' })])
    expect(pickable('bridge', m, vmbr).filter((x) => x.iface.includes('.')).map((x) => [x.iface, x.why])).toEqual([['vmbr2.5', 'stands on vmbr2'], ['ens2f0.5', 'has an address'], ['ens2f0.6', 'part of vmbr3']])
  })
  it('one of which only is not known what it carries can be chosen, with a word: the API tells (a freed card); beside something known it cannot', () => {
    const chip = (what) => ({ what, detail: 'ens2f0 is up, but Proxmox\'s network file does not say what for', via: [], after: false })
    for (const kind of ['bridge', 'bond']) expect(pickable(kind, N([I({ carries: [chip('unknown')] })]))).toEqual([{ iface: 'ens2f0', why: null, note: 'what it carries is not known' }])
    expect(pickable('bond', N([I({ carries: [chip('unknown'), chip('guests')] })]))[0].why).toBe('carries Guests, something unknown')
  })
  it('what is in it now stays there to be taken out, also when it is no card', () => {
    expect(pickable('bridge', n, n.interfaces[3]).filter((x) => ['ens3f0', 'tap9'].includes(x.iface))).toEqual([{ iface: 'ens3f0', why: null }, { iface: 'tap9', why: null }])
  })
})

describe('the plan', () => {
  const vmbr = I({ iface: 'vmbr2', type: 'bridge', members: ['ens3f0'] })
  it('of a new VLAN never has a name: the API makes it', () => {
    const p = planOf({ node: 'node4', op: 'create', type: 'vlan' }, N([I()]), { raw_device: 'ens2f0', id: '40' })
    expect(p.body).toEqual({ digest: 'd1', type: 'vlan', values: { raw_device: 'ens2f0', id: 40, mtu: null, autostart: true, comment: null, cidr: null, cidr6: null } })
    expect(p.check).toEqual({ ...p.body, op: 'create' })
    expect(p.name).toBe('ens2f0.40')
  })
  it('of a new bridge has one, of a change only the values, of a deletion only the digest', () => {
    expect(planOf({ node: 'node4', op: 'create', type: 'bridge' }, N([vmbr]), {}).body).toMatchObject({ iface: 'vmbr0' })
    const c = planOf({ node: 'node4', op: 'change', type: 'bridge', iface: 'vmbr2' }, N([vmbr]), { mtu: '9000' })
    expect(Object.keys(c.body)).toEqual(['digest', 'values'])
    expect(c.check).toMatchObject({ op: 'change', iface: 'vmbr2', type: 'bridge' })
    expect(planOf({ node: 'node4', op: 'delete', type: 'bridge', iface: 'vmbr2' }, N([vmbr]), {}).body).toEqual({ digest: 'd1' })
  })
  it('nothing changed, gone, another type, a node that cannot be changed any more', () => {
    const t = { node: 'node4', op: 'change', type: 'bridge', iface: 'vmbr2' }
    expect(planOf(t, N([vmbr]), {}).missing).toBe('Nothing is changed.')
    expect(planOf(t, N([]), {}).gone).toBeTruthy()
    expect(planOf(t, null, {}).gone).toBeTruthy()
    expect(planOf(t, N([{ ...vmbr, type: 'OVSBridge' }]), {}).gone).toBeTruthy()
    expect(planOf(t, N([{ ...vmbr, addresses: 'unknown' }]), {}).gone).toBeTruthy()
  })
})

describe('an answer', () => {
  it('lets a write through only when it says ok, and that nothing was refused', () => {
    expect(checkAnswer({ ok: true, refused: [], warnings: [], before: {}, after: {}, name: 'x' }).go).toBe(true)
    for (const a of [null, {}, { ok: true }, { ok: false, refused: [] }, { ok: true, refused: [{ code: 'x', text: 'y' }] }, { ok: true, refused: 'none' }, { ok: true, refused: [], warnings: null }]) expect(checkAnswer(a).go).toBe(false)
    expect(checkAnswer({ ok: true }).refused).toEqual([{ code: 'invalid_answer', text: 'Overvisor\'s answer could not be read, so nothing is sent.' }])
    expect(checkAnswer({ ok: false, refused: [{ code: 'carries', text: 'vmbr0 carries management' }], warnings: [] }).refused).toHaveLength(1)
  })
  it('before and after per value: only what differs of a change, all of a new and a deleted one', () => {
    expect(facts({ mtu: null, ports: ['a'], autostart: true }, { mtu: 9000, ports: ['a'], autostart: true })).toEqual([{ key: 'mtu', label: 'MTU', before: null, after: '9000' }])
    expect(facts({ ports: ['a', 'b'] }, { ports: [] })).toEqual([{ key: 'ports', label: 'Ports', before: 'a, b', after: 'none' }])
    expect(facts({}, { raw_device: 'ens2f0', autostart: false, mtu: null, id: 40 }).map((f) => [f.label, f.before, f.after])).toEqual([['On', null, 'ens2f0'], ['VLAN', null, '40'], ['Starts with the node', null, 'no']])
    expect(facts({ something: 1 }, {})[0]).toMatchObject({ label: 'something', before: '1', after: null })
  })
  it('wrong values by field, in both shapes that the API has', () => {
    expect(fieldErrors({ body: { detail: [{ field: 'values.cidr', msg: 'no host address' }] } })).toEqual({ cidr: 'no host address' })
    expect(fieldErrors({ body: { errors: { mtu: 'too large' } } })).toEqual({ mtu: 'too large' })
    expect(fieldErrors({ body: { detail: 'x' } })).toEqual({})
  })
  const E = (status, code, body = {}) => new OpsError('m', { status, code, body: { error: code, ...body } })
  it('what is known to be refused, and what is not known', () => {
    for (const [e, want] of [[E(409, 'refused'), 'no'], [E(409, 'changed'), 'no'], [E(409, 'busy'), 'no'], [E(403, 'node_config_off'), 'no'], [E(422, 'invalid'), 'no'], [E(403, 'node_privilege'), 'no'], [E(409, 'not_waiting'), 'no'], [E(500, 'state_failed'), 'no'], [E(503, 'cluster_unreachable'), 'no'], [E(504, 'write_uncertain'), 'unknown'], [E(502, 'staged_differs'), 'differs'], [E(502, 'write_uncertain'), 'unknown'],
      [new OpsError('x', { code: 'network' }), 'unknown'], [new OpsError('x', { status: 504 }), 'unknown'], [new OpsError('x', { status: 200, code: 'invalid_answer' }), 'unknown'], [E(500, 'something_new'), 'unknown'], [E(502, 'pve_refused', { upstream_status: 596 }), 'unknown']]) expect(outcomeOf(e), e.code).toBe(want)
  })
  it('every refusal of the guard is a row; every other one is one row with its reason', () => {
    expect(refusal(E(409, 'refused', { refused: [{ code: 'a', text: 'A' }, { code: 'b', text: 'B' }] }))).toEqual([{ code: 'a', text: 'A' }, { code: 'b', text: 'B' }])
    expect(refusal(E(409, 'refused'))).toEqual([{ code: 'refused', text: 'm' }])
    expect(refusal(E(409, 'changed'))[0].text).toMatch(/changed in the meantime/)
    expect(refusal(E(409, 'changed', { detail: 'A way has gone silent: x.' }))[0].text).toBe('A way has gone silent: x.') // the API knows what has changed
    expect(refusal(E(502, 'staged_differs', { detail: 'vmbr1: mtu' }))[0].text).toBe('vmbr1: mtu')
    expect(refusal(E(503, 'cluster_unreachable'))[0].text).toBe('No node of this cluster answers. Nothing was sent.')
  })
  it('a session that has ended says "sign in again", and not what was wrong with the token', () => {
    expect(refusal(E(401, 'unauthenticated', { detail: 'malformed token' }))).toEqual([{ code: 'unauthenticated', text: 'Your session has expired: sign in again.' }])
  })
  it('the first reason in short, for the line at the button', () => {
    expect(inShort([{ code: 'carries', text: 'bond0 carries management: x.' }, { code: 'mtu', text: 'y' }])).toBe('Refused: Needed, or not known.')
    expect(inShort([{ code: 'something_new', text: 'A reason of its own.' }])).toBe('Refused: A reason of its own.')
    expect(inShort([{ code: 'network', text: 'Overvisor does not answer.' }], 'Not checked')).toBe('Not checked: Overvisor does not answer.')
  })
  it('a read that is refused says why, like a write', async () => {
    const body = { error: 'refused', detail: 'The network of node3 cannot be read now.', refused: [{ code: 'node_offline', text: 'node3 is offline.' }] }
    const e = await createPveAdapter({ base: '/b', quiet: true, fetch: async () => new Response(JSON.stringify(body), { status: 409 }) }).getNetworkStaged('node3').catch((x) => x)
    expect(refusal(e)).toEqual(body.refused)
  })
  it('what is staged and the watch come as they are, without {data, fetched_at}; the clock is the answer\'s Date', async () => {
    const reader = (body) => createPveAdapter({ base: '/b', quiet: true, fetch: async () => new Response(JSON.stringify(body), { headers: { date: 'Mon, 05 Oct 2026 14:02:11 GMT' } }) })
    expect(await reader({ digest: 'd1', text: null, nothing: true }).getNetworkStaged('node3')).toEqual({ digest: 'd1', text: null, nothing: true })
    expect(await reader({ watch: null }).getNetworkWatch()).toEqual({ watch: null, at: Date.UTC(2026, 9, 5, 14, 2, 11) / 1000 })
    expect(await reader({ watch: null, blocked: 'x' }).getNetworkWatch()).toMatchObject({ watch: null, blocked: 'x' })
    await expect(reader({ data: { watch: null } }).getNetworkWatch()).rejects.toMatchObject({ kind: 'invalid' })
  })
})

describe('a word for every code', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '../..')
  const api = (f) => readFileSync(join(root, 'api/app', f), 'utf8')
  it('that the API\'s files can put into a row of refused or warnings', () => {
    const codes = new Set(['netguard.py', 'netwrite.py', 'netreads.py'].flatMap((f) => [...api(f).matchAll(/\brow\(\s*"([a-z_]+)"/g)].map((m) => m[1])))
    expect(codes.size).toBeGreaterThan(18)
    expect(['read_only', 'exists', 'not_understood', 'hidden', 'nothing', 'ha', 'moving', 'sdn_waits', 'busy', 'guests', 'migration', 'comes_up'].filter((c) => !codes.has(c))).toEqual([])
    expect([...codes].filter((c) => !wordOf(c))).toEqual([])
  })
  it('of the fix round, as api/README.md has them', () => {
    expect(['console_guest', 'tagged_guests', 'rewrites', 'guests_cut_off', 'console_guest_unknown', 'other_nodes', 'no_use', 'loop', 'not_waiting', 'autostart_off'].filter((c) => !wordOf(c))).toEqual([])
  })
  it('no word says that guests lose their network while a bridge changes: they do not', () => { expect(Object.values(WORDS).join(' ')).not.toMatch(/lose|while/) })
  it('one that is not known has none, and its text is shown as it came', () => { expect(wordOf('something_new')).toBeNull(); expect(wordOf('constructor')).toBeNull() })
})

describe('who can change a node', () => {
  const gate = { allowed: true, reason: null }, viewer = { allowed: false, reason: 'Needs overvisor-admins' }
  const n = (can, why = null) => ({ state: 'ok', edit: { can, why, digest: 'd1' }, interfaces: [] })
  it('while an apply is waited for the API says no of every node: the menus stay for an admin, a viewer has none', () => {
    expect(nodeEdit(n(false, 'The network of node3 is being applied.'), gate, 'Waiting for node3 after an apply')).toEqual({ can: true, why: null })
    expect(nodeEdit(n(false, 'The network of node3 is being applied.'), viewer, 'Waiting for node3 after an apply')).toEqual({ can: false, why: 'Needs overvisor-admins' })
    expect(nodeEdit(n(false, 'turned off'), gate)).toEqual({ can: false, why: 'turned off' })
    expect(nodeEdit({ state: 'unread', edit: { can: false, why: 'x', digest: null } }, gate, 'Waiting')).toEqual({ can: false, why: null })
  })
})

describe('the writer', () => {
  const sent = async (go, answer = { ok: true }) => {
    const fetch = vi.fn(async () => new Response(JSON.stringify(answer)))
    const out = await go(createNetworkWriter({ base: '/b', fetch }))
    return { out, call: fetch.mock.calls.map(([url, o]) => [o.method, url, o.body ? JSON.parse(o.body) : null])[0], fetch }
  }
  it('has the fixed routes of the contract, and no other', async () => {
    const d = { digest: 'd1' }
    expect((await sent((w) => w.check('node4', d))).call).toEqual(['POST', '/b/network/node4/check', d])
    expect((await sent((w) => w.write('node4', 'create', null, d))).call).toEqual(['POST', '/b/network/node4/interfaces', d])
    expect((await sent((w) => w.write('node4', 'change', 'bond1.60', d))).call).toEqual(['PUT', '/b/network/node4/interfaces/bond1.60', d])
    expect((await sent((w) => w.write('node4', 'delete', 'vmbr1', d))).call).toEqual(['DELETE', '/b/network/node4/interfaces/vmbr1', d])
    expect((await sent((w) => w.throwAway('node4', d))).call).toEqual(['DELETE', '/b/network/node4/staged', d])
    expect((await sent((w) => w.apply('node4', d))).call).toEqual(['POST', '/b/network/node4/apply', d])
    expect((await sent((w) => w.stopWaiting({ confirm: 'node4' }))).call).toEqual(['POST', '/b/network/watch/end', { confirm: 'node4' }])
  })
  it('sends nothing for a name that is none', async () => {
    for (const go of [(w) => w.check('../x', {}), (w) => w.write('node4', 'change', '../../x', {}), (w) => w.write('node4', 'delete', 'a/b', {}), (w) => w.write('node4', 'drop', 'vmbr1', {}), (w) => w.apply('a b', {})]) {
      const fetch = vi.fn()
      await expect(go(createNetworkWriter({ base: '/b', fetch }))).rejects.toThrow()
      expect(fetch).not.toHaveBeenCalled()
    }
  })
  it('a check that refuses is an answer, a write that does not say ok is not known', async () => {
    expect((await sent((w) => w.check('node4', {}), { ok: false, refused: [] })).out).toEqual({ ok: false, refused: [] })
    await expect(sent((w) => w.write('node4', 'create', null, {}), { ok: false })).rejects.toMatchObject({ code: 'invalid_answer' })
  })
})
