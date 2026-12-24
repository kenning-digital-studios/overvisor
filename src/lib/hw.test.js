// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: the hardware rows and each row form's diff → the API's PUT /hardware body (api/app/hardware.py shapes).
import { describe, expect, it } from 'vitest'
import vm218 from '../../fixtures/acme-lab/vm218_config.json'
import vm290 from '../../fixtures/acme-lab/vm290_config.json'
import {
  agent, availableMappings, boot, bootDisk, cdrom, cloudinit, describeResult, devices, disk, display, firmware, hardwareBody,
  hardwareRows, hasChanges, memory, mergeResults, needsTypedConfirm, net, newDisk, parseProps, pci, pendingChanges, processor, usb,
} from './hw'

// What overvisor-api returns for render1: no cipassword value, only the boolean (review L1).
const API290 = (({ cipassword, ...rest }) => ({ ...rest, cipassword_set: true }))(vm290)
const NODE1 = { node: 'node2', maxcpu: 32, maxmem: 160 * 2 ** 30 }

describe('rows', () => {
  it('groups shop1 (vm 218) as the Proxmox Hardware tab does', () => {
    const rows = hardwareRows(vm218)
    const ids = rows.map((r) => r.id)
    expect(ids).toEqual(expect.arrayContaining(['processor', 'memory', 'disk:scsi0', 'cdrom:ide2', 'net:net0', 'boot', 'firmware', 'devices', 'display', 'agent', 'cloudinit']))
    expect(rows.find((r) => r.id === 'processor').summary).toBe('8 vCPU (1 socket × 8 cores) · x86-64-v2-AES')
    expect(rows.find((r) => r.id === 'memory').summary).toBe('72 GiB · at least 72 GiB')
    expect(rows.find((r) => r.id === 'disk:scsi0').summary).toBe('san-vm:vm-218-disk-0 · 200G')
    expect(rows.find((r) => r.id === 'cdrom:ide2').label).toBe('Cloud-init drive (ide2)')
    expect(rows.find((r) => r.id === 'net:net0').summary).toBe('virtio BC:24:11:A0:D7:A9 · vmbr0')
    expect(rows.find((r) => r.id === 'display').summary).toBe('serial0 · serial0 socket')
  })

  it("shows render1's raw hostpci0 (0000:41:00,pcie=1) as a raw, read-only device row", () => {
    expect(vm290.hostpci0).toBe('0000:41:00,pcie=1')
    const row = hardwareRows(vm290).find((r) => r.id === 'device:hostpci0')
    expect(row).toMatchObject({ kind: 'hostpci', raw: true, summary: 'host 0000:41:00' })
    expect(pci.from(vm290.hostpci0)).toMatchObject({ raw: '0000:41:00', mapping: '' })
    const special = hardwareRows(vm290).find((r) => r.id === 'special:efidisk0')
    expect(special.summary).toBe('scratch:vm-290-disk-1 · 4m')
  })

  it('finds the boot disk', () => {
    expect(bootDisk(vm218)).toBe('scsi0')
    expect(bootDisk({ boot: 'order=ide2;virtio0;net0', ide2: 'none,media=cdrom', virtio0: 'local-lvm:vm-1-disk-0' })).toBe('virtio0')
  })
})

describe('processor', () => {
  const was = processor.from(vm218)
  it('reads the config', () => expect(was).toMatchObject({ cores: '8', sockets: '1', type: 'x86-64-v2-AES', flags: [], numa: false }))
  it('sends only what changed', () => {
    const r = processor.diff(was, { ...was, cores: '6', flags: ['+aes'] }, { node: NODE1 })
    expect(r.changes).toEqual({ cores: 6, cpu: { type: 'x86-64-v2-AES', flags: ['+aes'] } })
    expect(r.errors).toEqual([])
  })
  it('blocks more vCPUs than the node has, warns above 80 %', () => {
    expect(processor.diff(was, { ...was, cores: '33' }, { node: NODE1 }).errors[0]).toMatch(/more than node2 has \(32 CPUs\)/)
    expect(processor.diff(was, { ...was, cores: '27' }, { node: NODE1 }).warnings[0]).toMatch(/27 of the node's 32/)
  })
  it('clearing an optional field deletes it', () => {
    const w = { ...was, cpulimit: '2' }
    expect(processor.diff(w, { ...w, cpulimit: '' }).delete).toEqual(['cpulimit'])
    expect(processor.diff(was, { ...was, affinity: '0-3;8' }).errors[0]).toMatch(/affinity/)
  })
})

describe('memory', () => {
  const was = memory.from(vm218)
  it('warns above 80 % of node RAM and blocks above 100 %', () => {
    expect(memory.diff(was, { ...was, memory: '140000' }, { node: NODE1 }).warnings[0]).toMatch(/% of node2's memory/)
    expect(memory.diff(was, { ...was, memory: '170000' }, { node: NODE1 }).errors[0]).toMatch(/more than node2's memory/)
    expect(memory.diff(was, { ...was, memory: '81920' }, { node: NODE1 })).toMatchObject({ changes: { memory: 81920 }, errors: [], warnings: [] })
  })
  it('ballooning off is balloon 0; minimum above memory is refused', () => {
    expect(memory.diff(was, { ...was, ballooning: false }).changes).toEqual({ balloon: 0 })
    expect(memory.diff(was, { ...was, balloon: '80000' }).errors[0]).toMatch(/at most the memory/)
  })
})

describe('disks and CD/DVD', () => {
  it('edits options only, null removes one', () => {
    const was = disk.from(vm290.scsi3)
    expect(was).toEqual({ cache: '', discard: true, iothread: true, ssd: true, backup: false })
    expect(disk.diff('scsi3', was, { ...was, discard: false, backup: true }).changes).toEqual({ scsi3: { media: 'disk', discard: null, backup: true } })
    expect(disk.diff('sata0', was, { ...was }).errors).toEqual(['IO thread: virtio and SCSI disks only'])
  })
  it('new disk: free space shown as a warning when the size is larger', () => {
    const storages = [{ storage: 'local-lvm', type: 'lvmthin', avail: 10 * 1024 ** 3, active: 1, enabled: 1 }]
    const d = newDisk.empty(storages)
    const r = newDisk.diff({ ...d, size_gb: '32' }, { storages })
    expect(r.add_disks).toEqual([{ bus: 'scsi', storage: 'local-lvm', size_gb: 32, discard: 'on', iothread: true }])
    expect(r.warnings[0]).toMatch(/more than the 10 GiB free on local-lvm \(thin/)
    expect(newDisk.diff({ ...d, size_gb: '0' }).errors[0]).toMatch(/1 to 65536/)
  })
  it('CD/DVD: an ISO or empty', () => {
    const was = cdrom.from('none,media=cdrom')
    expect(cdrom.diff('sata0', was, { storage: 'local', iso: 'local:iso/a.iso' }).changes).toEqual({ sata0: { media: 'cdrom', iso: 'local:iso/a.iso' } })
    expect(cdrom.diff('sata0', cdrom.from('local:iso/a.iso,media=cdrom'), { storage: 'local', iso: '' }).changes).toEqual({ sata0: { media: 'cdrom', iso: null } })
  })
})

describe('network', () => {
  const bridges = [{ iface: 'vmbr0', bridge_vlan_aware: 1 }, { iface: 'vmbr1', bridge_vlan_aware: 0 }]
  it('reads the MAC from model=MAC and keeps it out of the body unless changed', () => {
    const was = net.from(vm218.net0)
    expect(was).toMatchObject({ model: 'virtio', macaddr: 'BC:24:11:A0:D7:A9', bridge: 'vmbr0' })
    expect(net.diff('net0', was, { ...was, tag: '20', firewall: true }, { bridges }).changes).toEqual({ net0: { model: 'virtio', bridge: 'vmbr0', tag: 20, firewall: true } })
  })
  it('checks bridge, VLAN tag, trunks, MTU', () => {
    const was = net.from(vm218.net0)
    expect(net.diff('net0', was, { ...was, bridge: 'vmbr9' }, { bridges }).errors).toEqual(['There is no bridge vmbr9 on this node'])
    expect(net.diff('net0', was, { ...was, tag: '4095' }, { bridges }).errors).toEqual(['VLAN tag: 1 to 4094'])
    expect(net.diff('net0', was, { ...was, bridge: 'vmbr1', trunks: '30' }, { bridges }).errors).toEqual(['Trunks need a VLAN-aware bridge'])
    expect(net.diff('net0', was, { ...was, model: 'e1000', mtu: '9000' }, { bridges }).errors[0]).toMatch(/MTU/)
  })
})

describe('the rest', () => {
  it('boot order', () => {
    const was = boot.from({ ...vm218, boot: 'order=scsi0;net0' })
    expect(was.items).toEqual([{ key: 'scsi0', on: true }, { key: 'net0', on: true }])
    expect(boot.diff(was, { items: [{ key: 'net0', on: true }, { key: 'scsi0', on: true }] }).changes).toEqual({ boot: { order: ['net0', 'scsi0'] } })
    expect(boot.diff(was, { items: was.items.map((i) => ({ ...i, on: false })) }).errors).toEqual(['Choose at least one boot device'])
  })
  it('firmware: machine type, vIOMMU, UEFI without EFI disk warns', () => {
    const was = firmware.from(vm218)
    const r = firmware.diff(was, { ...was, bios: 'ovmf', machine: 'q35', viommu: 'intel' }, { config: vm218 })
    expect(r.changes).toEqual({ bios: 'ovmf', machine: { type: 'q35', viommu: 'intel' } })
    expect(r.warnings[0]).toMatch(/EFI disk/)
    expect(firmware.diff(was, { ...was, machine: 'pc', viommu: 'intel' }).errors).toEqual(['Intel vIOMMU needs a q35 machine type'])
  })
  it('PCI: mapping only, available on this node, warns about live migration', () => {
    const mappings = [{ id: 'gpu-render', map: ['node=node1,path=0000:41:00,id=10de:26b1'] }, { id: 'nic-x710', map: ['node=node2,path=0000:03:00.1,id=8086:1572'] }]
    expect(availableMappings(mappings, 'node1').map((m) => m.id)).toEqual(['gpu-render'])
    const was = pci.from('')
    const r = pci.diff('hostpci1', was, { ...was, mapping: 'gpu-render', pcie: true }, { mappings, nodeName: 'node1', machine: 'q35' })
    expect(r.changes).toEqual({ hostpci1: { mapping: 'gpu-render', pcie: true } })
    expect(r.warnings).toEqual(['PCI passthrough: the VM cannot live-migrate while this device is attached'])
    expect(pci.diff('hostpci1', was, { ...was, mapping: 'nic-x710' }, { mappings, nodeName: 'node1' }).errors[0]).toMatch(/no device on this node/)
  })
  it('USB: mapping or spice', () => {
    expect(usb.diff('usb0', usb.from(''), { mode: 'spice', mapping: '', usb3: false, raw: null }).changes).toEqual({ usb0: { spice: true } })
    expect(usb.from('host=1-2').raw).toBe('1-2')
  })
  it('hotplug, display, agent', () => {
    const d = devices.from(vm218)
    expect(d).toEqual({ hotplug: ['network', 'disk', 'usb'], tablet: true })
    expect(devices.diff(d, { hotplug: [], tablet: false }).changes).toEqual({ hotplug: [], tablet: false })
    const ds = display.from(vm218)
    expect(display.diff(ds, { ...ds, serial: [false, false, false, false] }).errors).toEqual(['Display serial0 needs that serial port'])
    expect(display.diff(ds, { ...ds, vga: 'std', serial: [false, true, false, false] })).toMatchObject({ changes: { vga: { type: 'std' }, serial1: 'socket' }, delete: ['serial0'] })
    const a = agent.from(vm218)
    expect(a).toEqual({ enabled: true, freeze_fs: true, fstrim_cloned_disks: true, type: 'virtio' })
    expect(agent.diff(a, { ...a, enabled: false }).changes).toEqual({ agent: { enabled: false, fstrim_cloned_disks: true } })
  })
  it('cloud-init: password write-only, keys one per line, IP per NIC', () => {
    const was = cloudinit.from(API290)
    expect(was.passwordSet).toBe(true)
    expect(was.password).toBe('')
    expect(was.ips[0]).toMatchObject({ mode: 'static', ip: '10.20.0.75/24', gw: '10.20.0.1' })
    const key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZha2VGYWtlRmFrZUZha2VGYWtlRmFrZUZha2UwMDAx test' // FakeFake… bytes: no private half
    const r = cloudinit.diff(was, { ...was, password: 'Fake-Pass-1', sshkeys: key, ips: { 0: { ...was.ips[0], mode: 'dhcp' } }, nameserver: '10.20.0.60' })
    expect(r.changes).toEqual({ cipassword: 'Fake-Pass-1', sshkeys: [key], ipconfig0: { ip: 'dhcp' }, nameserver: ['10.20.0.60'] })
    expect(describeResult(r)).toContain('cipassword: new password (not shown)')
    expect(cloudinit.diff(was, { ...was, sshkeys: 'nope' }).errors[0]).toMatch(/not an OpenSSH public key/)
    expect(cloudinit.diff(was, { ...was, ips: { 0: { ...was.ips[0], ip: '10.0.0.5' } } }).errors[0]).toMatch(/prefix/)
  })
  it('review L1: whether a password is set comes from the API\'s boolean; Remove sends only delete', () => {
    expect(API290).not.toHaveProperty('cipassword')
    expect(cloudinit.from(vm290).passwordSet).toBe(false) // a raw value is never read
    const was = cloudinit.from(API290)
    expect(was.passwordSet).toBe(true)
    expect(hardwareRows(API290).find((r) => r.id === 'cloudinit').summary).toContain('password set')
    const r = cloudinit.diff(was, { ...was, clearPassword: true })
    expect(r).toMatchObject({ changes: {}, delete: ['cipassword'] })
    expect(cloudinit.diff(cloudinit.from(vm218), { ...cloudinit.from(vm218), clearPassword: true }).delete).toEqual([])
  })
  it('review M1/M2: no scope IDs, Unicode line breaks or C1 controls in cloud-init fields', () => {
    const was = cloudinit.from(API290)
    const key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZha2VGYWtlRmFrZUZha2VGYWtlRmFrZUZha2UwMDAx'
    for (const sep of ['\x85', '\u2028', '\u2029', '\x9b']) {
      expect(cloudinit.diff(was, { ...was, sshkeys: `${key} x${sep}runcmd:` }).errors.join()).toMatch(/line separators|not an OpenSSH/)
      expect(cloudinit.diff(was, { ...was, ciuser: `root${sep}` }).errors.length).toBeGreaterThan(0)
      expect(cloudinit.diff(was, { ...was, searchdomain: `example.org${sep}` }).errors.length).toBeGreaterThan(0)
      expect(cloudinit.diff(was, { ...was, password: `Fake${sep}` }).errors[0]).toMatch(/one line/)
    }
    expect(cloudinit.diff(was, { ...was, sshkeys: `${key} caf\u00e9` }).errors[0]).toMatch(/not an OpenSSH/)
    expect(cloudinit.diff(was, { ...was, sshkeys: `${key} admin@build1 (laptop)` }).errors).toEqual([])
    const v6 = { ...was.ips[0], mode6: 'static', ip6: 'fe80::1%z,ip=dhcp/64' }
    expect(cloudinit.diff(was, { ...was, ips: { 0: v6 } }).errors[0]).toMatch(/IPv6/)
  })
})

describe('bodies and pending', () => {
  it('merges rows into one body with only the changed keys and the digest', () => {
    const p = processor.from(vm290)
    const r = mergeResults([processor.diff(p, { ...p, cores: '6' }), { changes: {}, delete: ['serial0'], add_disks: [], errors: [], warnings: [] }])
    expect(hasChanges(r)).toBe(true)
    const body = hardwareBody(r, vm290.digest)
    expect(body).toEqual({ digest: vm290.digest, changes: { cores: 6 }, delete: ['serial0'] })
    expect(JSON.stringify(body)).not.toContain('hostpci0')
  })
  it('asks for the typed name when the boot disk or the last NIC goes', () => {
    expect(needsTypedConfirm(vm218, { delete: ['net0'] })).toMatch(/last network device/)
    expect(needsTypedConfirm(vm218, { delete: ['scsi0'] })).toMatch(/boot disk/)
    expect(needsTypedConfirm(vm218, { delete: ['serial0'] })).toBeNull()
  })
  it('reads pending rows, including the write-only one', () => {
    const p = pendingChanges([{ key: 'cores', value: '4', pending: '6' }, { key: 'memory', value: '8192' }, { key: 'serial0', value: 'socket', delete: 1 }, { key: 'cipassword', set: true, pending_set: true }])
    expect(Object.keys(p)).toEqual(['cores', 'serial0', 'cipassword'])
    expect(p.cores).toEqual({ value: '4', pending: '6', delete: false, secret: false })
    expect(p.cipassword.secret).toBe(true)
  })
  it('parses property strings like the API', () => {
    expect(parseProps('virtio=BC:24:11:A0:D7:A9,bridge=vmbr0', 'model')).toEqual({ virtio: 'BC:24:11:A0:D7:A9', bridge: 'vmbr0' })
  })
})
