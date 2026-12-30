// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest'
import { createOpsClient } from '../data/ops'
import { nameProblem } from '../components/StorageContent'
import { addNet, batchForm, batchOf, canImport, cpuText, driverNote, effective, importBody, hostOf, importForm, importNodes, importTargets, kindOf, newWarnings, problemsWith, readDescription, rowName, safeText, stopOf, storageOption } from './imports'

const vm = { name: 'app-web1', ostype: 'l26', cores: 2, sockets: 1, memory: 4096, bios: 'seabios', scsihw: null }
const OVA = { volid: 'local:import/app-web1.ova', name: 'app-web1.ova', kind: 'ova', format: 'ova', size: 1000, seen: 'a'.repeat(64), vm,
  disks: [{ key: 'scsi0', file: 'd.vmdk', size: 20 }], nets: [{ key: 'net0', model: 'vmxnet3', mac: '02:00:5e:10:00:01' }], needs_working: true,
  working: [{ storage: 'files-smb', avail: 5, shared: true }], problems: [] }

describe('safeText', () => {
  it('drops what is not seen or turns the text around, and cuts', () => {
    expect(safeText('a\u202eb\u0000c\nd')).toBe('a b c d')
    expect(safeText('x'.repeat(900))).toHaveLength(200)
    expect(safeText('😀'.repeat(20), 5)).toBe('😀😀😀😀…')
    expect(safeText({ toString: () => 'no' })).toBe('')
    expect(safeText(null)).toBe('')
  })
})

describe('the list', () => {
  it('names the kind by the format, and a row without a name by its volume', () => {
    expect(['ova', 'ovf', 'qcow2', 'raw', 'vmdk', 'vmx', 'constructor', undefined].map((format) => kindOf({ format }))).toEqual(['ova', 'ova', 'disk', 'disk', 'disk', 'esxi', null, null])
    expect(rowName({ volid: 'local:import/x.ova' })).toBe('x.ova')
    expect(rowName({ volid: 'esxi-lab:dc1/store1/a b/a b.vmx', name: 'a b' })).toBe('a b')
  })
})

describe('readDescription', () => {
  it('passes a good answer on', () => {
    const d = readDescription(OVA)
    expect(d).toMatchObject({ kind: 'ova', size: 1000, seen: 'a'.repeat(64), needs_working: true, working: OVA.working, disks: OVA.disks })
    expect(d.vm).toEqual({ name: 'app-web1', ostype: 'l26', cores: 2, sockets: 1, memory: 4096, bios: 'seabios' })
    expect(d.nets[0].mac).toBe('02:00:5E:10:00:01')
    expect(stopOf(d)).toBeNull()
  })
  it('makes everything that is not of its kind unknown', () => {
    const d = readDescription({ ...OVA, size: '12', vm: { name: 7, ostype: 'l26,args=x', cores: -1, sockets: 1.5, memory: 'x', bios: 'other' }, disks: [null, { key: 'scsi0', file: ['x'], size: NaN }], nets: [{ key: 'net0', model: 3, mac: 'zz' }], working: 'x' })
    expect(d.size).toBeNull()
    expect(d.vm).toEqual({ name: '7', ostype: null, cores: null, sockets: null, memory: null, bios: 'seabios' })
    expect(d.disks).toEqual([{ key: 'scsi0', file: '', size: null }])
    expect(d.nets).toEqual([{ key: 'net0', model: '3', mac: null }])
    expect(d.working).toEqual([])
    expect(readDescription(null)).toMatchObject({ vm: null, disks: [], problems: [] })
  })
  it('stops for a level it does not know, and puts what stops first', () => {
    const d = readDescription({ ...OVA, problems: [{ code: 'a', level: 'warn', text: 'A' }, { code: 'b', level: 'severe', text: 'B' }] })
    expect(d.problems.map((p) => [p.code, p.level])).toEqual([['b', 'stop'], ['a', 'warn']])
    expect(stopOf(d)?.text).toBe('B')
  })
})

it('cpuText', () => {
  expect([[1, 1], [4, 2], [2, null], [null, 1]].map(([cores, sockets]) => cpuText({ cores, sockets }))).toEqual(['1 core', '2 × 4 cores', '2 cores', 'Not known'])
})

it('the volume goes to the API as one encoded value', async () => {
  const urls = []
  const ops = createOpsClient({ base: '', fetch: async (u) => { urls.push(u); return { ok: true, status: 200, type: 'basic', json: async () => ({ data: OVA }) } } })
  await ops.importDescription('node1', 'local', 'local:import/a b&content=x.ova')
  expect(urls).toEqual(['/nodes/node1/storage/local/import?volume=local%3Aimport%2Fa+b%26content%3Dx.ova'])
  await expect(ops.importDescription('node1', '../x', 'v')).rejects.toThrow('invalid storage')
})

describe('the form', () => {
  const ctx = { node: 'node1', targets: ['san-vm', 'local-lvm'], bridges: ['vmbr1', 'vmbr0'], names: new Set(['taken']), usedIds: new Set([101]) }
  const d = readDescription(OVA)
  const f = importForm(d)
  const fieldsOf = (patch, desc = d, c = ctx) => importBody({ ...importForm(desc), ...patch }, desc, 'local', c).errors.map((e) => e.field)

  it('goes out as the contract has it, with the defaults filled in', () => {
    const { body, errors } = importBody(f, d, 'local', ctx)
    expect(errors).toEqual([])
    expect(Object.keys(body).sort()).toEqual(['agent', 'bios', 'controller', 'cores', 'disks', 'memory', 'name', 'nets', 'node', 'ostype', 'pool', 'seen', 'sockets', 'storage', 'tags', 'target', 'vmid', 'volume', 'working'])
    expect(body).toMatchObject({ controller: 'virtio-scsi', target: 'san-vm', working: 'files-smb', vmid: null, pool: null, agent: false, nets: [{ key: 'net0', bridge: 'vmbr0', vlan: null, model: 'virtio', keep_mac: false }] })
    expect(JSON.stringify(body)).not.toContain('d.vmdk')
  })
  it('takes SATA and E1000E for all but Linux, until something is chosen', () => {
    for (const ostype of ['win11', 'win10', 'other', 'l24', '']) expect(effective({ ...f, ostype }, d, ctx)).toMatchObject({ controller: 'sata', nets: [{ model: 'e1000e' }] })
    expect(effective({ ...f, ostype: 'win11', controller: 'pvscsi' }, d, ctx).controller).toBe('pvscsi')
    expect(driverNote({ ...f, ostype: 'win11' })).toBe('SATA and E1000E: Windows starts without extra drivers.')
    expect(driverNote({ ...f, ostype: 'win11', controller: 'virtio-scsi' })).toBeNull()
    expect(driverNote(f)).toBeNull()
  })
  it('names each field to fix', () => {
    expect(fieldsOf({ name: 'taken', vmid: '101', tags: 'a a', cores: '0', memory: '', ostype: '' })).toEqual(['vm-name', 'vm-id', 'vm-tags', 'vm-ostype', 'vm-cores', 'vm-memory'])
    expect(fieldsOf({ target: 'gone', working: 'gone', disks: [{ key: 'scsi0', storage: 'gone', take: true }] })).toEqual(['imp-target', 'imp-scsi0', 'imp-working'])
    expect(fieldsOf({ disks: [{ key: 'scsi0', storage: 'gone', take: false }] })).toEqual(['imp-disks'])
    expect(fieldsOf({ nets: [{ key: 'net0', bridge: 'vmbr9', vlan: '4095', model: '', keep_mac: false }] })).toEqual(['imp-net0', 'imp-net0-vlan'])
    expect(fieldsOf({}, d, { ...ctx, bridges: null })).toEqual(['imp-nets'])
    expect(fieldsOf({}, d, { ...ctx, targets: [] })).toEqual(['imp-target'])
    expect(fieldsOf({}, { ...d, working: [...d.working, { storage: 'imp-work', avail: 1, shared: false }] })).toEqual(['imp-working'])
  })
  it('refuses UEFI on LSI, as the API does', () => {
    expect(fieldsOf({ controller: 'lsi', bios: 'ovmf' })).toEqual(['imp-controller'])
    expect(fieldsOf({ controller: 'lsi' })).toEqual([])
  })
  it('has room for six SATA disks', () => {
    const seven = { ...d, disks: Array.from({ length: 7 }, (_, i) => ({ key: `scsi${i}`, file: 'x', size: 1 })) }
    expect(fieldsOf({}, seven)).toEqual([])
    expect(fieldsOf({ ostype: 'win11' }, seven)).toEqual(['imp-controller'])
    expect(fieldsOf({ ostype: 'win11', disks: importForm(seven).disks.map((x, i) => ({ ...x, take: i > 0 })) }, seven)).toEqual([])
  })
  it('keeps a MAC address only where the file has one; a new card is not one of the file', () => {
    const more = addNet({ ...f, nets: [] }, d)
    expect(more.nets[0].key).toBe('net1')
    const nets = [{ ...f.nets[0], keep_mac: true }, { ...more.nets[0], keep_mac: true }]
    expect(importBody({ ...f, nets }, d, 'local', ctx).body.nets.map((n) => n.keep_mac)).toEqual([true, false])
    let full = f
    for (let i = 0; i < 12; i++) full = addNet(full, d)
    expect(new Set(full.nets.map((n) => n.key)).size).toBe(8)
  })
  it('is empty for a disk image, which needs no working storage', () => {
    const disk = readDescription({ ...OVA, kind: 'disk', vm: null, nets: [], needs_working: false, working: [], disks: [{ key: 'disk0', file: 'a.vmdk', size: null }] })
    expect(importForm(disk)).toMatchObject({ name: '', ostype: '', cores: '', memory: '', nets: [{ key: 'net0' }] })
    expect(importBody({ ...importForm(disk), name: 'a', ostype: 'l26', cores: '1', memory: '512' }, disk, 'local', ctx).body).toMatchObject({ working: null, disks: [{ key: 'disk0', storage: null, take: true }] })
  })
  it('is there for a file and an ESXi VM, not for an .ovf', () => {
    expect(['ova', 'qcow2', 'raw', 'vmdk', 'ovf', 'vmx'].map((format) => canImport({ format }))).toEqual([true, true, true, true, false, true])
  })
})

it('the names of files to import, as the API takes them', () => {
  const ok = (name, download) => nameProblem('import', name, download) === null
  expect(['a.ova', 'a=b+c.vmdk', 'a..b.ova', '../a.ova', 'a b.ova', 'a.ovf', '.a.ova', `${'a'.repeat(247)}.ova`].map((n) => ok(n))).toEqual([true, true, false, false, false, false, false, false])
  expect(['a.ova', 'a+b.ova', `${'a'.repeat(61)}.ova`].map((n) => ok(n, true))).toEqual([true, false, false])
  expect(nameProblem('iso', 'a=b.iso')).toContain('ending in .iso or .img')
})

describe('an ESXi host', () => {
  it('has its address and what is not checked from the storage; its name is not told', () => {
    expect(hostOf({ type: 'esxi', server: '10.20.0.60', username: 'import', 'skip-cert-verification': 1 })).toEqual({ server: '10.20.0.60', unchecked: true })
    expect(hostOf({ type: 'esxi', server: 'esx1.acme.example' })).toEqual({ server: 'esx1.acme.example', unchecked: false })
    expect(hostOf({ type: 'nfs', server: 'x' })).toBeNull()
    expect(readDescription({ ...OVA, kind: 'esxi', host: { server: 'a\u202eb', unchecked_certificate: true, username: 'x' } }).host).toEqual({ server: 'a b', unchecked_certificate: true })
    expect(readDescription({ ...OVA, host: { server: 'x' } }).host).toBeUndefined()
  })
  it('is reached from every node that may use it; a file on a node is not', () => {
    const online = ['node1', 'node2', 'node3']
    expect(importNodes({ type: 'esxi' }, online, 'node2')).toEqual(online)
    expect(importNodes({ type: 'esxi', nodes: 'node3,node9' }, online, 'node3')).toEqual(['node3'])
    expect(importNodes({ type: 'dir' }, online, 'node2')).toEqual(['node2'])
  })
})

it('a disk of unknown size is told once: the plan repeats what the description says', () => {
  const again = 'The size of scsi0 is not known: Overvisor cannot say whether it fits'
  const d = readDescription({ ...OVA, problems: [{ code: 'disk_size_unknown', level: 'warn', text: 'The size of scsi0 is not known, so the free space cannot be checked for it' }] })
  expect(newWarnings(d, [again, 'Other'])).toEqual(['Other'])
  expect(newWarnings(readDescription(OVA), [again])).toEqual([again])
})

describe('the target storages', () => {
  const fleet = [{ storage: 'files-smb', type: 'cifs' }, { storage: 'local-lvm', type: 'lvmthin' }, { storage: 'san-vm', type: 'lvm' }]
  const on = (storage, avail, more = {}) => ({ storage, avail, active: 1, enabled: 1, total: 1000, used: 0, ...more })
  const names = (...a) => importTargets(...a).map((s) => s.storage)
  it('begin with the one with the most room, and end with those that can be a working storage', () => {
    expect(names(fleet, [on('files-smb', 900), on('local-lvm', 20), on('san-vm', 30)])).toEqual(['san-vm', 'local-lvm', 'files-smb'])
    expect(names([fleet[0], { storage: 'local', type: 'dir' }], [on('files-smb', 5), on('local', 6)])).toEqual(['local', 'files-smb'])
  })
  it('have the room that Proxmox calls available, not total minus used', () => {
    const [s] = importTargets([fleet[1]], [on('local-lvm', 55 * 1024 ** 3)])
    expect(storageOption(s)).toEqual({ value: 'local-lvm', label: 'local-lvm (55.0 GiB free)' })
  })
  it('leave out what is not active, and tell no room that was not read', () => {
    expect(names(fleet, [on('files-smb', 1), on('local-lvm', 9, { active: 0 }), on('san-vm', 9, { enabled: 0 })])).toEqual(['files-smb'])
    expect(importTargets(fleet, null).map(storageOption).map((o) => o.label)).toEqual(['local-lvm', 'san-vm', 'files-smb'])
  })
  it('keep their order when the figures change', () => {
    const rows = [on('files-smb', 900), on('local-lvm', 40), on('san-vm', 30)]
    expect(importTargets(fleet, rows, ['san-vm', 'local-lvm', 'files-smb'])).toMatchObject([{ storage: 'san-vm', avail: 30 }, { storage: 'local-lvm', avail: 40 }, { storage: 'files-smb' }])
    expect(names(fleet, rows, ['san-vm'])).toEqual(['san-vm', 'local-lvm', 'files-smb'])
  })
})

const LSI = { code: 'lsi_uefi', level: 'warn', text: 'UEFI cannot start from an LSI controller', fix: null }
it('the warning about UEFI and LSI is there only with LSI', () => {
  const d = readDescription({ ...OVA, problems: [LSI, { code: 'other', level: 'warn', text: 'B' }] })
  expect(['lsi', 'virtio-scsi', 'sata', 'pvscsi', undefined].map((c) => problemsWith(d, c).length)).toEqual([2, 1, 1, 1, 1])
})

describe('several VMs', () => {
  const ctx = { node: 'node1', targets: ['san-vm', 'local-lvm'], avail: { 'san-vm': 100, 'local-lvm': 25 }, bridges: ['vmbr0', 'vmbr1'], names: new Set(['taken']), usedIds: new Set([101]) }
  const one = (name, more = {}, vmMore = {}) => ({ volid: `esxi-lab:dc1/store1/${name}/${name}.vmx`, name,
    d: readDescription({ ...OVA, volid: `esxi-lab:dc1/store1/${name}/${name}.vmx`, name, kind: 'esxi', needs_working: false, working: [], vm: { ...vm, name, ...vmMore }, ...more }) })
  const at = (n) => `esxi-lab:dc1/store1/${n}/${n}.vmx`
  const run = (vms, patch = {}, c = ctx) => batchOf(vms, { ...batchForm(), ...patch }, 'esxi-lab', c)

  it('sends each as a VM of its own, with the common choices and the models by system', () => {
    const b = run([one('a'), one('b', {}, { ostype: 'win10' })], { vlan: '30', bridge: 'vmbr1', target: 'san-vm', ids: { [at('b')]: '205' } })
    expect(b.errors).toEqual([])
    expect(b.bytes).toBe(40)
    expect(b.items.map((x) => [x.name, x.vmid, x.controller, x.working, x.storage, x.volume, x.nets])).toEqual([
      ['a', null, 'virtio-scsi', null, 'esxi-lab', at('a'), [{ key: 'net0', bridge: 'vmbr1', vlan: 30, model: 'virtio', keep_mac: false }]],
      ['b', 205, 'sata', null, 'esxi-lab', at('b'), [{ key: 'net0', bridge: 'vmbr1', vlan: 30, model: 'e1000e', keep_mac: false }]]])
    expect(JSON.stringify(b.items)).not.toContain('d.vmdk')
  })
  it('leaves out what is stopped, not read or needs its own dialog, with the reason', () => {
    const seven = Array.from({ length: 7 }, (_, i) => ({ key: `scsi${i}`, file: 'x', size: 1 }))
    const b = run([one('a'), one('on', { problems: [{ code: 'guest_running', level: 'stop', text: 'Runs', fix: 'Shut it down' }] }), { volid: at('gone'), name: 'gone', d: null, error: 'No such VM' }, one('w', { disks: seven }, { ostype: 'win10' }), one('empty', { vm: null })])
    expect(b.rows.map((r) => r.out?.text.slice(0, 20) ?? null)).toEqual([null, 'Runs', 'No such VM', 'Disk controller: SAT', expect.any(String)])
    expect(b.items.map((x) => x.name)).toEqual(['a'])
    expect(b.errors).toEqual([])
  })
  it('says nothing about LSI, which is never used here, and keeps the other warnings', () => {
    const problems = [LSI, { code: 'efi_state_lost', level: 'warn', text: 'EFI' }]
    const b = run([one('a', { problems }), one('b', { problems }, { ostype: 'win10' })])
    expect(b.rows.map((r) => r.warnings.map((p) => p.code))).toEqual([['efi_state_lost'], ['efi_state_lost']])
  })
  it('sends nothing while one name or ID is wrong or there twice', () => {
    const b = run([one('a'), one('b'), one('taken'), one('c')], { names: { [at('b')]: 'A' }, ids: { [at('a')]: '300', [at('c')]: '300' } })
    expect(b.errors.map((e) => e.field)).toEqual(['vm-name-1', 'vm-name-2', 'vm-id-3'])
    expect(b.items).toEqual([])
  })
  it('checks the common choices once, and the space for the sum', () => {
    expect(run([one('a'), one('b')], { target: 'local-lvm' }).errors).toEqual([{ field: 'imp-target', msg: expect.stringContaining('local-lvm has') }])
    expect(run([one('a')], { target: 'local-lvm' }).errors).toEqual([])
    expect(run([one('a'), one('b')], { vlan: '5000', bridge: 'vmbr9', target: 'gone' }).errors.map((e) => e.field).sort()).toEqual(['imp-bridge', 'imp-target', 'imp-vlan'])
    expect(run([one('a')], {}, { ...ctx, bridges: null }).errors.map((e) => e.field)).toEqual(['imp-bridge'])
  })
})
