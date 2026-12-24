// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: what the VM header's menus offer and why an item is disabled; the palette's panel verbs; the action bar's
// collapse arithmetic. Pure functions: src/components/ui02.test.js tests the components.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { buildIndex, panelResults, searchIndex } from '../components/CommandPalette'
import { filterGuests, sortGuests } from './guests'
import { addressesOf, ageLabel, cloudinitIp, ipMap, primaryIp, reasonText } from './ips'
import { hardwareRows } from './hw'
import {
  ADD_ITEMS, EDIT_ITEMS, PANEL_IDS, addHardwareReasons, likelyPower, newestSnapshots, panelTitle, pendingLabel, powerItems,
  rowStatus, visibleCount,
} from './vmMenus'

const ROOT = join(import.meta.dirname, '..', '..')
const fixture = (vmid) => JSON.parse(readFileSync(join(ROOT, `fixtures/acme-lab/vm${vmid}_config.json`), 'utf8'))
const erp1 = JSON.parse(readFileSync(join(ROOT, 'fixtures/ui-02-synthetic/vm210_config.json'), 'utf8'))
const byId = (list) => Object.fromEntries([...list.main, ...list.hard].map((i) => [i.id, i]))

describe('Power menu: every item, state-dependent, never hidden', () => {
  it('running: Shut down, Reboot, Suspend, Stop and Reset possible; Start and Resume disabled with the reason', () => {
    const p = byId(powerItems({ status: 'running' }))
    expect(Object.keys(p)).toEqual(['start', 'shutdown', 'reboot', 'suspend', 'resume', 'stop', 'reset'])
    expect(p.start.reason).toBe('Already running')
    expect(p.resume.reason).toMatch(/not paused|Not paused/)
    for (const id of ['shutdown', 'reboot', 'suspend', 'stop', 'reset']) expect(p[id].reason).toBeNull()
  })
  it('stopped: only Start; the rest say why', () => {
    const p = byId(powerItems({ status: 'stopped' }))
    expect(p.start.reason).toBeNull()
    for (const id of ['shutdown', 'reboot', 'suspend', 'resume', 'stop', 'reset']) expect(p[id].reason).toBeTruthy()
  })
  it('paused: Resume possible, Suspend not', () => {
    const p = byId(powerItems({ status: 'paused' }))
    expect(p.resume.reason).toBeNull()
    expect(p.suspend.reason).toBeTruthy()
  })
  it('Stop (hard) and Reset (hard) are destructive and typed; the person\'s reason comes after the state', () => {
    const p = byId(powerItems({ status: 'running' }, () => 'Read-only: you are not in overvisor-admins'))
    expect(p.stop).toMatchObject({ danger: true, typed: true, reason: 'Read-only: you are not in overvisor-admins' })
    expect(p.reset).toMatchObject({ danger: true, typed: true })
    expect(byId(powerItems({ status: 'stopped' }, () => 'viewer')).start.reason).toBe('viewer')
    expect(byId(powerItems({ status: 'running' }, () => 'viewer')).start.reason).toBe('Already running')
  })
  it('the split button\'s action: Start when stopped, Shut down when running, Resume when paused', () => {
    expect(likelyPower('stopped')).toBe('start')
    expect(likelyPower('running')).toBe('shutdown')
    expect(likelyPower('paused')).toBe('resume')
  })
})

describe('Add hardware: disabled with the reason', () => {
  it('erp1 (OVMF, EFI disk, TPM): EFI and TPM say "already"; no PCI mappings on node5', () => {
    const r = addHardwareReasons(erp1, { node: 'node5', mappingsPci: [] })
    expect(r.efidisk0).toBe('Already has an EFI disk')
    expect(r.tpmstate0).toBe('Already has a TPM')
    expect(r.hostpci).toBe('No PCI mappings on node5')
    for (const id of ['disk', 'net', 'cdrom', 'usb', 'serial', 'cloudinit']) expect(r[id]).toBeNull()
  })
  it('SeaBIOS: "EFI disk needs OVMF"; a cloud-init drive already there says so', () => {
    const r = addHardwareReasons(fixture(214), { node: 'node4', mappingsPci: [] })
    expect(r.efidisk0).toMatch(/^EFI disk needs OVMF/)
    expect(r.cloudinit).toBe('Already has a Cloud-Init drive')
    expect(r.tpmstate0).toBeNull()
  })
  it('PCI: possible only with a mapping for this node; "checking" while the list loads', () => {
    const maps = [{ id: 'gpu', map: ['node=node1,path=0000:41:00'] }]
    expect(addHardwareReasons(erp1, { node: 'node1', mappingsPci: maps }).hostpci).toBeNull()
    expect(addHardwareReasons(erp1, { node: 'node5', mappingsPci: maps }).hostpci).toBe('No PCI mappings on node5')
    expect(addHardwareReasons(erp1, { node: 'node5', mappingsPci: null }).hostpci).toMatch(/Checking/)
  })
  it('full buses: no free slot', () => {
    const full = { ...erp1 }
    for (let i = 0; i <= 31; i++) full[`net${i}`] = 'virtio,bridge=vmbr0'
    for (let i = 0; i <= 3; i++) full[`serial${i}`] = 'socket'
    const r = addHardwareReasons(full, { node: 'node5', mappingsPci: [] })
    expect(r.net).toMatch(/network slots are in use/)
    expect(r.serial).toBe('All four serial ports are in use')
  })
  it('a template, a container, no config, a viewer: every item says why', () => {
    expect(Object.values(addHardwareReasons(erp1, { node: 'node5', template: true })).every((v) => /Template/.test(v))).toBe(true)
    expect(Object.values(addHardwareReasons(null, { node: 'node5', kind: 'ct' })).every((v) => /Containers/.test(v))).toBe(true)
    expect(Object.values(addHardwareReasons(null, { node: 'node5' })).every((v) => /could not be read/.test(v))).toBe(true)
    expect(Object.values(addHardwareReasons(null, { node: 'node5', loading: true })).every((v) => v === 'Loading the VM configuration…')).toBe(true)
  })
  it('the nine items, in the work order\'s order, each with its panel', () => {
    expect(ADD_ITEMS.map((a) => a.label)).toEqual(['Hard disk', 'Network card', 'CD/DVD drive', 'PCI device (mapping)', 'USB device (mapping or SPICE)', 'Serial port', 'EFI disk', 'TPM state', 'Cloud-Init drive'])
    for (const a of ADD_ITEMS) expect(PANEL_IDS).toContain(a.panel)
  })
})

describe('Edit Settings, panels, chips', () => {
  it('the thirteen groups, in order, labelled as in the work order', () => {
    expect(EDIT_ITEMS.map((e) => e.label)).toEqual(['Processor (CPU)', 'Memory', 'Storage', 'Network', 'CD/DVD', 'Boot order', 'Firmware & machine', 'Devices (PCI, USB)', 'Display & serial', 'QEMU agent', 'Cloud-Init', 'Options', 'High availability'])
    for (const e of EDIT_ITEMS) expect(PANEL_IDS).toContain(e.id)
  })
  it('deep-link ids: cpu, add-disk, snapshots are panels; anything else is not', () => {
    for (const id of ['cpu', 'add-disk', 'snapshots', 'snapshot', 'pending', 'delete', 'hw-resize']) expect(PANEL_IDS).toContain(id)
    expect(PANEL_IDS).not.toContain('nonsense')
  })
  it('titles read "Processor · erp1"', () => {
    expect(panelTitle('cpu', 'erp1')).toBe('Processor · erp1')
    expect(panelTitle('add-disk', 'erp1')).toMatch(/^Add hard disk · erp1$/)
    expect(panelTitle('rollback', 'erp1', { snap: 'pre-upgrade' })).toMatch(/pre-upgrade/)
  })
  it('the pending chip: "2 changes pending restart"', () => {
    expect(pendingLabel(1)).toBe('1 change pending restart')
    expect(pendingLabel(2)).toBe('2 changes pending restart')
  })
  it('Snapshots menu: the newest five, newest first', () => {
    const snaps = Array.from({ length: 7 }, (_, i) => ({ name: `s${i}`, snaptime: 1000 + i }))
    expect(newestSnapshots(snaps, 5).map((s) => s.name)).toEqual(['s6', 's5', 's4', 's3', 's2'])
  })
  it('Hardware table status: pending, raw, mapped', () => {
    const rows = Object.fromEntries(hardwareRows(fixture(290), {}).map((r) => [r.id, r]))
    expect(rowStatus(rows['device:hostpci0'], fixture(290), [])).toEqual(['raw'])
    expect(rowStatus({ key: 'hostpci1', keys: ['hostpci1'] }, { hostpci1: 'mapping=gpu,pcie=1' }, [])).toEqual(['mapped'])
    expect(rowStatus(rows.processor, fixture(290), ['cores'])).toEqual(['pending'])
    expect(rowStatus(rows['net:net0'], fixture(290), [])).toEqual([])
  })
})

describe('the action bar collapses from the right, never wraps', () => {
  it('all fit: nothing collapses (More is always there for a VM: Convert, Delete)', () => {
    expect(visibleCount([100, 150, 120], 80 + 106 + 156 + 126, 80, 6)).toBe(3)
    expect(visibleCount([100, 150, 120], 80 + 106 + 156 + 125, 80, 6)).toBe(2)
  })
  it('too narrow: the rightmost go to More first, keeping room for More itself', () => {
    expect(visibleCount([100, 150, 120, 100], 380, 80, 6)).toBe(2)
    expect(visibleCount([100, 150, 120], 200, 80, 6)).toBe(1)
    expect(visibleCount([100, 150, 120], 50, 80, 6)).toBe(0)
  })
})

describe('command palette: "edit cpu erp1", "add disk 231"', () => {
  const index = [
    { kind: 'guest', qemu: true, template: false, vmid: 210, title: 'erp1', sub: 'VM 210 · node5', terms: ['erp1', '210'] },
    { kind: 'guest', qemu: true, template: false, vmid: 231, title: 'demo1', sub: 'VM 231 · node3', terms: ['demo1', '231'] },
    { kind: 'guest', qemu: true, template: true, vmid: 901, title: 'tpl', sub: 'VM 901', terms: ['tpl', '901'] },
  ]
  it('opens the guest with that panel', () => {
    expect(panelResults(index, 'edit cpu erp1').map((r) => r.to)).toEqual(['/guests/210?panel=cpu'])
    expect(panelResults(index, 'add disk 231').map((r) => r.to)).toEqual(['/guests/231?panel=add-disk'])
    expect(panelResults(index, '  Edit   Memory erp1').map((r) => r.to)).toEqual(['/guests/210?panel=memory'])
  })
  it('not for templates, and only when the text starts with the verb', () => {
    expect(panelResults(index, 'edit cpu tpl')).toEqual([])
    expect(panelResults(index, 'erp1 edit cpu')).toEqual([])
  })
})

// ---- UI-02 addition: the guest agent's IP addresses (src/lib/ips.js) ----
describe('primary IP address', () => {
  const agent = JSON.parse(readFileSync(join(ROOT, 'fixtures/ui-02-synthetic/agent_interfaces.json'), 'utf8')).guests
  // shaped as app/ips.py returns them (loopback dropped, families split)
  const shape = (vmid) => agent[vmid].result
    .filter((i) => i.name !== 'lo' && !/^loopback/i.test(i.name))
    .map((i) => ({ name: i.name, mac: null,
      ipv4: (i['ip-addresses'] ?? []).filter((a) => a['ip-address-type'] === 'ipv4').map((a) => ({ address: a['ip-address'], prefix: a.prefix })),
      ipv6: (i['ip-addresses'] ?? []).filter((a) => a['ip-address-type'] === 'ipv6').map((a) => ({ address: a['ip-address'].split('%')[0], prefix: a.prefix })) }))
  const iface = (name, ...v4) => ({ name, mac: null, ipv4: v4.map((address) => ({ address, prefix: 24 })), ipv6: [] })

  it('erp1: 10.20.0.60; nothing else worth listing (link-local IPv6 left out)', () => {
    expect(addressesOf(shape('210'))).toEqual({ primary: '10.20.0.60', rest: [] })
  })
  it('a docker host whose bridges come first: the LAN address, the bridges and wg0 in the rest', () => {
    const a = addressesOf(shape('218'))
    expect(a.primary).toBe('10.20.0.68')
    expect(a.rest.map((x) => `${x.address}·${x.iface}`)).toEqual(['172.20.0.1·br-9e0d1c2b3a4f', '172.17.0.1·docker0', '10.8.0.1·wg0'])
  })
  it('render1: not tailscale0, not the 169.254 link-local one', () => {
    expect(primaryIp(shape('290'))).toBe('10.20.0.75')
  })
  it('skips docker0, br-*, veth*, wg*, tailscale*, cni*, flannel* and 169.254/16, 172.17–31/16', () => {
    for (const name of ['docker0', 'br-abc', 'veth1', 'wg0', 'tailscale0', 'cni0', 'flannel.1']) {
      expect(primaryIp([iface(name, '10.1.1.1'), iface('eth0', '10.2.2.2')])).toBe('10.2.2.2')
    }
    expect(primaryIp([iface('eth0', '169.254.1.1', '172.17.0.5', '172.31.9.9', '172.16.0.4')])).toBe('172.16.0.4')
    expect(primaryIp([iface('eth0', '172.32.0.4')])).toBe('172.32.0.4')
  })
  it('none passes: the first IPv4 anyway; no IPv4 at all: none', () => {
    expect(primaryIp([iface('docker0', '172.17.0.1'), iface('wg0', '10.8.0.1')])).toBe('172.17.0.1')
    expect(primaryIp([{ name: 'eth0', mac: null, ipv4: [], ipv6: [{ address: '2001:db8::5', prefix: 64 }] }])).toBeNull()
    expect(primaryIp([])).toBeNull()
  })
  it('the cloud-init fallback and the age', () => {
    expect(cloudinitIp({ ipconfig0: 'ip=10.20.0.64/24,gw=10.20.0.1' })).toBe('10.20.0.64')
    expect(cloudinitIp({ ipconfig0: 'ip=dhcp' })).toBeNull()
    expect(ageLabel(1000, 1040)).toBe('40 s ago')
    expect(ageLabel(1000, 1000 + 125)).toBe('2 min ago')
    expect(reasonText('not configured')).toBe('no guest agent configured')
  })
  it('the list filter finds a guest by any of its addresses; the IP column sorts numerically', () => {
    const guests = [{ vmid: 218, name: 'shop1', tags: '' }, { vmid: 210, name: 'erp1', tags: '' }, { vmid: 214, name: 'crm1', tags: '' }]
    const ips = ipMap({ rows: [{ vmid: 218, interfaces: shape('218') }, { vmid: 210, interfaces: shape('210') }, { vmid: 214, interfaces: shape('214') }] })
    const ctx = { ips, ha: new Map(), health: new Map() }
    expect(filterGuests(guests, { q: '10.20.0.60' }, ctx).map((g) => g.vmid)).toEqual([210])
    expect(filterGuests(guests, { q: '10.8.0' }, ctx).map((g) => g.vmid)).toEqual([218])
    expect(sortGuests(guests, 'ip', 'asc', ctx).map((g) => g.vmid)).toEqual([210, 214, 218]) // .90 < .93 < .96
  })
  it('the palette finds erp1 by its address', () => {
    const index = buildIndex({ guests: [{ vmid: 210, name: 'erp1', node: 'node5', status: 'running', tags: '' }], nodes: [], storageConfig: [],
      ips: ipMap({ rows: [{ vmid: 210, interfaces: shape('210') }] }) })
    expect(searchIndex(index, '10.20.0.60').map((r) => r.title)).toEqual(['erp1'])
  })
})
