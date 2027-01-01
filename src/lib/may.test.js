// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { rowActionList } from '../components/VmHardware'
import { rowEditable } from '../components/HardwareTable'
import { createPveAdapter } from '../data/pve'
import { CT_ACTIONS, CT_PANELS } from './ct'
import { CT_ADD_ITEMS, CT_EDIT_ITEMS, ctEditRows, ctRowActions, ctRowEditable } from './ctEdit'
import { hardwareRows } from './hw'
import { NEEDS, lacks, lacksTitle } from './may'
import { ACTIONS } from './vm'
import { ADD_ITEMS, EDIT_ITEMS, PANEL_IDS } from './vmMenus'

const { may: EXAMPLE } = JSON.parse(readFileSync(new URL('../../api/tests/cln.example.json', import.meta.url)))
const DOC = readFileSync('docs/PVE-PRIVILEGES.md', 'utf8')
const unnamed = (kind, ids) => [...new Set(ids)].filter((id) => !Object.hasOwn(NEEDS[kind], id))

describe('every action of the menus is in the table, if only as not checked', () => {
  // these open a list or what waits; what they hold is asked for itself
  const LISTS = ['snapshots', 'pending', 'review']
  it('of a VM', () => {
    expect(unnamed('vm', [...ACTIONS, ...EDIT_ITEMS].map((x) => x.id))).toEqual([])
    expect(unnamed('vm', ADD_ITEMS.map((x) => x.panel))).toEqual([])
    expect(unnamed('vm', PANEL_IDS.filter((p) => !p.startsWith('hw-') && !LISTS.includes(p) && !Object.hasOwn(NEEDS.ct, p)))).toEqual([])
  })
  it('of a container', () => {
    expect(unnamed('ct', [...CT_ACTIONS, ...CT_EDIT_ITEMS].map((x) => x.id))).toEqual([])
    expect(unnamed('ct', [...CT_ADD_ITEMS.map((x) => x.panel), ...CT_PANELS.filter((p) => !LISTS.includes(p))])).toEqual([])
  })
  it('of each device', () => {
    const rows = hardwareRows({ cores: 2, memory: 2048, scsi0: 'ceph-vm:vm-1-disk-0,size=8G', ide2: 'local:iso/a.iso,media=cdrom', ide0: 'ceph-vm:vm-1-cloudinit,media=cdrom', unused0: 'ceph-vm:vm-1-disk-1',
      net0: 'virtio=BC:24:11:00:00:01,bridge=vmbr0', efidisk0: 'ceph-vm:vm-1-disk-2,size=4M', hostpci0: 'mapping=gpu', usb0: 'mapping=key', serial0: 'socket', bios: 'ovmf', boot: 'order=scsi0', agent: '1' })
    const kinds = rows.filter((r) => rowEditable(r) || rowActionList(r).length).map((r) => r.kind)
    expect(new Set(kinds).size).toBeGreaterThan(12)
    expect(unnamed('vm', kinds.map((k) => `hw:${k}`))).toEqual([])
    const ct = { nets: [{ key: 'net0' }], volumes: [{ key: 'rootfs', kind: 'volume', options: [] }, { key: 'mp0', kind: 'bind', options: [] }], unused: [{ key: 'unused0' }], nesting: false, features: [], env_names: [], lxc_keys: [] }
    const ctKinds = ctEditRows({ config: { cores: 1, memory: 512, swap: 512 }, ct, status: null, pending: {} }).filter((r) => ctRowEditable(r) || ctRowActions(r).length).map((r) => r.kind)
    expect(ctKinds).toEqual(expect.arrayContaining(['volume', 'unused', 'net', 'processor', 'memory', 'timezone']))
    expect(unnamed('ct', ctKinds.map((k) => `hw:${k}`))).toEqual([])
  })
  it('with privileges that the document names', () => {
    const all = Object.values(NEEDS).flatMap((t) => Object.values(t)).flatMap((n) => n ?? []).flatMap((p) => p.split('|'))
    expect([...new Set(all)].filter((p) => !DOC.includes(p))).toEqual([])
  })
})

describe('what is said', () => {
  const guest = EXAMPLE.guest.data
  it('names what is missing and where', () => {
    expect(lacks(guest, 'vm', 'start')).toBe('Your Proxmox account lacks VM.PowerMgmt on /vms/104')
    expect(lacks(EXAMPLE.cluster.data, 'cluster', 'maintenance')).toBe('Your Proxmox account lacks Sys.Modify on /')
    expect(lacks(EXAMPLE.nothing_allowed.data, 'vm', 'rollback')).toBe('Your Proxmox account lacks VM.Snapshot or VM.Snapshot.Rollback on /vms/105')
  })
  it('nothing where nothing is missing, one of two is enough, or it is not checked', () => {
    for (const id of ['console', 'snapshot', 'rollback', 'backup', 'cpu', 'restore', 'boot', 'constructor']) expect(lacks(guest, 'vm', id), id).toBeNull()
    expect(lacks({ path: '/vms/104', privileges: ['VM.Snapshot.Rollback'] }, 'vm', 'rollback')).toBeNull()
    expect(lacks(EXAMPLE.node.data, 'node', 'reboot')).toBeNull()
  })
  it('nothing while it is not known', () => {
    for (const name of ['off', 'not_signed_in', 'no_answer']) expect(lacks(EXAMPLE[name].data, 'vm', 'start'), name).toBeNull()
  })
  it('is a title; other reasons are not', () => {
    const why = lacks(guest, 'vm', 'start')
    expect(lacksTitle(why)).toBe(why)
    for (const other of ['Already running', null, undefined]) expect(lacksTitle(other)).toBeUndefined()
  })
})

describe('the route', () => {
  const read = (on, body, status = 200, seen = []) => createPveAdapter({ base: '', fetch: async (url) => { seen.push(url); return new Response(JSON.stringify(body), { status }) } }).getMay(on)
  it('asks for one object and takes only an answer about it', async () => {
    const seen = []
    expect(await read('vms/104', EXAMPLE.guest, 200, seen)).toEqual(EXAMPLE.guest.data)
    expect(await read('cluster', EXAMPLE.cluster, 200, seen)).toEqual(EXAMPLE.cluster.data)
    expect(seen).toEqual(['/pve-signin/may?on=vms/104', '/pve-signin/may?on=cluster'])
    await expect(read('vms/105', EXAMPLE.guest)).rejects.toMatchObject({ kind: 'invalid' })
    await expect(read('vms/104', { data: { path: '/vms/104', privileges: null } })).rejects.toMatchObject({ kind: 'invalid' })
  })
  it('null is not known, and so is an old answer; a failure is an error', async () => {
    expect(await read('vms/104', EXAMPLE.not_signed_in)).toBeNull()
    expect(await read('vms/104', { ...EXAMPLE.guest, stale: true })).toBeNull()
    await expect(read('vms/104', { detail: 'Not Found' }, 404)).rejects.toMatchObject({ kind: 'not_found' })
  })
  it('no other form is sent', async () => {
    for (const on of ['', 'vms/1', 'vms/104/x', 'storage/../x', 'nodes/a&b=c', 'pool/x']) await expect(read(on, EXAMPLE.guest), on).rejects.toThrow('invalid object')
  })
})
