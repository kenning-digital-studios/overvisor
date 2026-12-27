// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 3: a container's forms, from its config to the body of the API's routes.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  CT_ADD_ITEMS, CT_EDIT_ITEMS, CT_TEMPLATE, MOVE_RUNNING, ctAttach, ctBody, ctConsole, ctCpu, ctDns, ctEditReason, ctEditRowId, ctEditRows, ctFreeKey, ctMemory, ctNeedsTyped, ctNesting, ctNet,
  ctNewVolume, ctNext, ctRevertable, ctRowActions, ctRowEditable, ctRowReason, ctTimezone, ctVolume, formOf, rebase,
} from './ctEdit'
import { CT_NOT_MANAGED, CT_PROTECTED, ctEditRefusal } from './ctActions'
import { pendingChanges } from './hw'

const ALL = JSON.parse(readFileSync('fixtures/lxc-01-synthetic/containers-acme-lab.json', 'utf8'))
const page = (id) => ALL[id].page.data
const state = (id, pending = pendingChanges(ALL[id].pending.data)) => ({ ...page(id), pending })
const next = (id, pending) => ctNext(state(id, pending))
const change = (m, id, over, ctx) => { const f = m.from(next(id, {})); return m.diff(f, { ...f, ...over }, ctx) }
const only = (r) => ({ changes: r.changes, delete: r.delete, errors: r.errors })
const sent = (changes, del = []) => ({ changes, delete: del, errors: [] })

describe('the settings with what is pending in them', () => {
  it('ci1: a form starts from what will be', () => {
    const n = next(312)
    expect(n.nesting).toBe(false)
    expect(next(312, {}).nesting).toBe(true)
    expect(ctDns.from(n)).toMatchObject({ nameserver: '', searchdomain: 'lab.acme.example' })
  })
  it('a pending network and mount point are read, a removed one is gone, and neither key is free', () => {
    const n = next(312, {
      net0: { pending: 'name=eth0,bridge=vmbr1,ip=dhcp,tag=20,firewall=1,hwaddr=BC:24:11:00:00:01,type=veth' }, mp0: { delete: true },
      mp1: { pending: 'scratch:vm-312-disk-2,mp=/data,size=8G,backup=1,mountoptions=noatime;discard,acl=1' },
    })
    expect(n.nets.find((x) => x.key === 'net0')).toMatchObject({ bridge: 'vmbr1', ip: 'dhcp', tag: 20, firewall: true, hwaddr: 'BC:24:11:00:00:01' })
    expect(n.volumes.map((v) => v.key)).toEqual(['rootfs', 'mp1'])
    expect(ctVolume.from(n, 'mp1')).toMatchObject({ mp: '/data', backup: true, acl: 'on', mountoptions: ['discard', 'noatime'] })
    expect(ctFreeKey(n, 'mp')).toBe('mp2')
    expect(ctFreeKey({ taken: new Set(Array.from({ length: 32 }, (_, i) => `net${i}`)) }, 'net')).toBeNull()
  })
})

describe('what is offered', () => {
  const info = (id) => ({ state: 'ok', data: page(id) })
  it('each reason, and in which order', () => {
    expect(ctEditReason('cpu', { info: info(312) })).toBeNull()
    expect(ctEditReason('cpu', { info: info(315), template: true })).toBe(CT_NOT_MANAGED)
    expect(ctEditReason('options', { info: info(315) })).toBe(CT_NOT_MANAGED)
    expect(ctEditReason('cpu', { info: { state: 'unreadable' } })).toMatch(/could not be read/)
    expect(ctEditReason('options', { info: info(312), silent: true })).toMatch(/could not be read/)
    expect(ctEditReason('cpu', { info: info(314), template: true })).toBe(CT_TEMPLATE)
    expect(ctEditReason('options', { info: info(314), template: true })).toBeNull()
    expect(ctEditReason('cpu', { info: info(312), pending: 'error' })).toMatch(/pending changes could not be read/)
    expect(ctEditReason('options', { info: info(312), pending: 'error' })).toBeNull()
  })
  it('every group has a row, every row its actions; nothing that is never sent has a form', () => {
    const rows = ctEditRows(state(312))
    for (const e of CT_EDIT_ITEMS.filter((x) => x.groups)) expect(rows.some((r) => e.groups.includes(r.group)), e.id).toBe(true)
    expect(CT_ADD_ITEMS.map((a) => a.id)).toEqual(['disk', 'net'])
    const of = (id) => ctRowActions(rows.find((r) => r.id === id)).map(([k]) => k)
    expect([of('rootfs'), of('mp0'), of('net0'), of('memory')]).toEqual([['resize', 'move'], ['resize', 'move', 'detach'], ['remove'], []])
    expect(rows.some((r) => r.id === 'swap')).toBe(false)
    expect(ctEditRowId('swap')).toBe('memory')
    const media = ctEditRows(state(315))
    for (const r of media.filter((x) => /bind|device|env|entrypoint|lxc|hook/i.test(`${x.type} ${x.id}`))) expect(ctRowEditable(r), r.id).toBe(false)
    expect(['features', 'mp0', 'net3', 'unused1', 'hostname'].every(ctRevertable)).toBe(true)
    expect(['cmode', 'entrypoint', 'env', 'dev0', 'lxc', 'arch', 'hookscript', 'lock', 'nesting'].some(ctRevertable)).toBe(false)
  })
  it('why an action of a volume is not possible', () => {
    const c = { ...page(312), status: 'running' }
    const mp0 = { id: 'mp0', kind: 'volume' }
    expect(ctRowReason(mp0, 'move', c)).toBe(MOVE_RUNNING)
    expect(ctRowReason(mp0, 'move', { ...c, status: 'stopped' })).toBeNull()
    expect(ctRowReason(mp0, 'resize', c)).toBeNull()
    expect(ctRowReason(mp0, 'resize', { ...c, pending: { mp0: { delete: true } } })).toBe('mp0 is removed at the next start: revert that first')
    expect(ctRowReason(mp0, 'edit', { ...c, config: { ...c.config, protection: 1 } })).toBe(CT_PROTECTED)
    expect(ctRowReason({ id: 'net0', kind: 'net' }, 'remove', { ...c, config: { ...c.config, protection: 1 } })).toBeNull()
    expect(ctRowReason(mp0, 'edit', { ...c, ct: { ...c.ct, volumes: [{ key: 'mp0', idmap: true }] } })).toMatch(/own ID mapping/)
  })
})

describe('each form sends only what changed', () => {
  it('nothing changed: nothing', () => {
    for (const m of [ctCpu, ctMemory, ctDns, ctTimezone, ctConsole, ctNesting]) expect(only(change(m, 312, {}))).toEqual(sent({}))
    const n = next(312)
    for (const v of n.volumes) expect(ctVolume.diff(v.key, ctVolume.from(n, v.key), ctVolume.from(n, v.key), n).changes).toEqual({})
    for (const x of n.nets) expect(ctNet.diff(x.key, ctNet.from(n, x.key), ctNet.from(n, x.key), n).changes).toEqual({})
  })
  it('processor and memory: the limits of the contract', () => {
    expect(only(change(ctCpu, 313, { cores: '8192', cpulimit: '1.125', cpuunits: '500000' }))).toEqual(sent({ cores: 8192, cpulimit: 1.125, cpuunits: 500000 }))
    for (const bad of [{ cores: '' }, { cores: '0' }, { cores: '8193' }, { cores: '1.5' }, { cpulimit: '1.1234' }, { cpulimit: '8193' }, { cpulimit: '-1' }, { cpuunits: '500001' }]) {
      const r = change(ctCpu, 313, bad)
      expect([r.errors.length, r.changes, r.delete], JSON.stringify(bad)).toEqual([1, {}, []])
    }
    const f = formOf({ cores: '2', cpulimit: '1', cpuunits: '100' })
    expect(ctCpu.diff(f, { ...f, cpulimit: '', cpuunits: '' }).delete).toEqual(['cpulimit', 'cpuunits'])
    expect(change(ctCpu, 313, { cores: '99' }, { node: { node: 'node1', maxcpu: 32 } }).warnings).toEqual(['node1 has 32 CPUs'])
    expect(only(change(ctMemory, 313, { memory: '16', swap: '0' }))).toEqual(sent({ memory: 16, swap: 0 }))
    expect(change(ctMemory, 313, { memory: '15', swap: '' }).errors).toHaveLength(2)
    expect(ctMemory.from({ config: {} })).toMatchObject({ memory: '512', swap: '512' }) // not set: Proxmox's default, not none
    const node = { node: { node: 'node1', maxmem: 10 * 2 ** 30 } }
    expect(change(ctMemory, 313, { memory: '9216' }, node).warnings).toEqual([expect.stringMatching(/^90 % of node1's memory/)])
    expect(change(ctMemory, 313, { memory: '8192' }, node).warnings).toEqual([])
  })
  it('DNS, time zone, console, nesting', () => {
    expect(only(change(ctDns, 312, { nameserver: '10.20.0.60, 2001:db8::1', searchdomain: '' }))).toEqual(sent({ nameserver: ['10.20.0.60', '2001:db8::1'] }, page(312).config.searchdomain ? ['searchdomain'] : []))
    expect(change(ctDns, 312, { nameserver: '10.20.0.300' }).errors).toHaveLength(1)
    expect(change(ctDns, 312, { nameserver: '10.20.0.1 10.20.0.2 10.20.0.3 10.20.0.4' }).errors).toHaveLength(1)
    for (const t of ['host', 'Europe/Zurich', 'America/Argentina/Salta', 'Etc/UTC']) expect(change(ctTimezone, 313, { timezone: t }).changes).toEqual({ timezone: t })
    for (const t of ['UTC', '../etc', 'Europe/', 'Europe/Zu rich']) expect(change(ctTimezone, 313, { timezone: t }).errors, t).toHaveLength(1)
    expect(only(change(ctConsole, 313, { tty: '6', console: false }))).toEqual(sent({ tty: 6, console: false }))
    expect(ctConsole.from(next(312))).not.toHaveProperty('cmode') // shown, never set (rule 8)
    expect(change(ctConsole, 313, { cmode: 'shell' }).changes).toEqual({})
    expect(change(ctConsole, 313, { tty: '7' }).errors).toEqual(['Number of ttys: 0 to 6'])
    expect(change(ctNesting, 312, { nesting: false }).changes).toEqual({ nesting: false })
  })
  it('a network is sent whole; the MAC address only when it was changed', () => {
    const n = next(312, {})
    const was = ctNet.from(n, 'net0')
    const f = { ...was, mode: 'static', ip: '10.20.0.82/24', gw: '10.20.0.1', mode6: 'auto', tag: '20', firewall: true, link_down: true, mtu: '1400', rate: '12.5' }
    const whole = { name: was.name, bridge: was.bridge, ip: '10.20.0.82/24', gw: '10.20.0.1', ip6: 'auto', tag: 20, firewall: true, link_down: true, mtu: 1400, rate: 12.5 }
    expect(only(ctNet.diff('net0', was, f, n))).toEqual(sent({ net0: whole }))
    expect(ctNet.diff('net0', was, { ...f, hwaddr: 'bc:24:11:aa:bb:cc' }, n).changes.net0.hwaddr).toBe('BC:24:11:AA:BB:CC')
    expect(ctNet.diff('net0', was, { ...f, mode: 'dhcp', gw: '10.20.0.1' }, n).changes.net0).toMatchObject({ ip: 'dhcp' })
    expect(ctNet.diff('net0', was, { ...f, mode: 'dhcp' }, n).changes.net0).not.toHaveProperty('gw')
    for (const bad of [{ name: 'lo' }, { name: 'a b' }, { name: 'a234567890123456' }, { name: '..' }, { bridge: '' }, { tag: '4095' }, { mtu: '63' }, { rate: '1.2345' }, { hwaddr: '01:00:00:00:00:01' }, { ip: '10.20.0.82' }, { ip: '10.20.0.82/33' }, { gw: 'x' }, { mode6: 'static', ip6: '10.20.0.1/24' }]) {
      expect(ctNet.diff('net0', was, { ...f, ...bad }, n).errors, JSON.stringify(bad)).toHaveLength(1)
    }
    expect(ctNet.diff('net0', was, { ...f, bridge: 'vmbr9' }, n, { bridges: [{ iface: 'vmbr0' }] }).errors).toEqual(['There is no bridge vmbr9 on this node'])
    const add = ctNet.empty(n, [{ iface: 'vmbr1' }])
    expect(add).toMatchObject({ name: 'eth1', bridge: 'vmbr1', mode: 'dhcp' })
    expect(ctNet.diff('net1', null, add, n).changes).toEqual({ net1: { name: 'eth1', bridge: 'vmbr1', ip: 'dhcp', firewall: true } })
    expect(ctNet.diff('net1', null, { ...add, name: 'eth0' }, n).errors).toEqual(['Name: another network is called eth0'])
  })
  it('a volume: only the options that changed, null for the default; the volume itself never', () => {
    const n = { volumes: [{ key: 'mp0', mp: '/srv', backup: true, ro: true, options: ['noatime', 'acl=1', 'replicate=0'] }, { key: 'mp1', mp: '/data', options: [] }], nets: [], taken: new Set(['mp0', 'mp1']) }
    const was = ctVolume.from(n, 'mp0')
    expect(only(ctVolume.diff('mp0', was, { ...was, backup: false, ro: false, acl: '', replicate: true, mountoptions: [] }, n))).toEqual(sent({ mp0: { backup: null, ro: null, acl: null, replicate: null, mountoptions: null } }))
    expect(only(ctVolume.diff('mp0', was, { ...was, mp: '/srv/x', acl: 'off', replicate: true, mountoptions: ['discard', 'noatime'] }, n))).toEqual(sent({ mp0: { mp: '/srv/x', acl: false, replicate: null, mountoptions: ['discard', 'noatime'] } }))
    for (const mp of ['', 'srv', '/', '/srv/', '/a/../b', '/a b', '/a,b', '/data']) expect(ctVolume.diff('mp0', was, { ...was, mp }, n).errors, mp).toHaveLength(1)
    const add = { ...ctNewVolume.empty([{ storage: 'scratch', active: 1 }]), mp: '/new', size_gb: '4' }
    expect(ctBody(ctNewVolume.diff('mp2', add, n), 'd')).toEqual({ digest: 'd', add_volumes: [{ key: 'mp2', storage: 'scratch', size_gb: 4, mp: '/new', backup: true }] })
    expect(ctNewVolume.diff('mp2', { ...add, size_gb: '0', storage: '' }, n).errors).toHaveLength(2)
    expect(ctAttach.body('mp2', { ...ctAttach.empty(), mp: '/new' }, 'd')).toEqual({ key: 'mp2', mp: '/new', backup: true, digest: 'd' })
    expect(ctAttach.problem('mp2', { mp: '/data' }, n)).toBe('Path: another volume is mounted at /data')
    expect(ctNewVolume.diff('mp2', { ...add, size_gb: '65536' }, n).errors).toEqual([])
    expect(ctNewVolume.diff('mp2', { ...add, size_gb: '65537' }, n).errors).toEqual(['Size: 1 to 65536 GiB'])
    const on = ctVolume.from({ volumes: [{ key: 'mp0', mp: '/srv', options: [] }] }, 'mp0')
    expect(ctVolume.diff('mp0', on, { ...on, replicate: false }, n).changes).toEqual({ mp0: { replicate: false } })
  })
  it('quotas are taken off and never set, whatever the form holds', () => {
    const n = { volumes: [{ key: 'mp0', mp: '/srv', options: ['quota=1'] }, { key: 'mp1', mp: '/data', options: [] }], nets: [], taken: new Set() }
    const [has, not] = [ctVolume.from(n, 'mp0'), ctVolume.from(n, 'mp1')]
    expect([has.quota, not.quota]).toEqual([true, false])
    expect(ctVolume.diff('mp0', has, { ...has, quota: false }, n).changes).toEqual({ mp0: { quota: null } })
    expect(ctVolume.diff('mp0', has, { ...has, ro: true }, n).changes).toEqual({ mp0: { ro: true } })
    const all = [ctVolume.diff('mp1', not, { ...not, quota: true }, n), ctNewVolume.diff('mp2', { ...ctNewVolume.empty([]), mp: '/new', quota: true }, n), ctAttach.body('mp2', { ...ctAttach.empty(), mp: '/new', quota: true }, 'd')]
    expect(JSON.stringify(all)).not.toContain('"quota":true')
  })
  it('the path of a new or attached volume is free now and after the next start; that of one that exists, after it', () => {
    const n = next(312, { mp0: { pending: 'scratch:vm-312-disk-1,mp=/srv/ci,size=40G' } })
    const add = (mp) => ctNewVolume.diff('mp1', { ...ctNewVolume.empty([]), storage: 'scratch', mp }, n).errors
    expect(add('/var/lib/ci')).toEqual(['Path: mp0 is mounted at /var/lib/ci until the next start'])
    expect(add('/srv/ci')).toEqual(['Path: another volume is mounted at /srv/ci'])
    expect(add('/new')).toEqual([])
    expect(ctAttach.problem('mp1', { mp: '/var/lib/ci' }, n)).toBe('Path: mp0 is mounted at /var/lib/ci until the next start')
    expect(ctAttach.problem('mp1', { mp: '/var/lib/ci' }, next(312, { mp0: { delete: true } }))).toBe('Path: mp0 is mounted at /var/lib/ci until the next start')
    const was = ctVolume.from(n, 'mp0')
    expect(ctVolume.diff('mp0', was, { ...was, mp: '/var/lib/ci' }, n).errors).toEqual([])
  })
})

it('a config that was read again: what was typed stays, what someone else changed is not taken back', () => {
  const edit = { ...formOf({ cores: '2', cpulimit: '' }), cores: '4' }
  const fresh = formOf({ cores: '3', cpulimit: '1' })
  const now = rebase(edit, fresh)
  expect(now).toMatchObject({ cores: '4', cpulimit: '1' })
  expect(only(ctCpu.diff({ ...fresh, cpuunits: '' }, { ...now, cpuunits: '' }))).toEqual(sent({ cores: 4 }))
})

it('the last network wants the name, also with another one waiting for its removal', () => {
  const del = (...keys) => ({ changes: {}, delete: keys, add_disks: [] })
  const n = (...keys) => ({ nets: keys.map((key) => ({ key })) })
  expect(ctNeedsTyped(n('net0'), del('net0'))).toMatch(/last network/)
  expect(ctNeedsTyped(n('net0', 'net1'), del('net0'))).toBeNull()
  expect(ctNeedsTyped(n('net0'), { ...del('net0'), changes: { net1: {} } })).toBeNull()
  expect(ctNeedsTyped(n(), del('cpulimit'))).toBeNull()
})

it("a refusal is the API's sentence; the names of refused settings beside it", () => {
  expect(ctEditRefusal('grow_gb: Value error, Proxmox cannot shrink a volume', { error: 'bad_request' })).toBe('grow_gb: Proxmox cannot shrink a volume')
  expect(ctEditRefusal('Proxmox refused the change', { errors: { timezone: 'x' } })).toBe('Proxmox refused the change: timezone')
  expect(ctEditRefusal('Stop the container to move a volume.', { error: 'wrong_state' })).toBe('Stop the container to move a volume.')
})
