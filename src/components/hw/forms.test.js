// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// VM-01: the hardware row forms (src/components/hw/), driven like a person would, each through its model's diff
// (src/lib/hw.js) to the body the API gets. The forms are controlled: a tiny harness holds the state.
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h, useState } from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import vm290 from '../../../fixtures/acme-lab/vm290_config.json'
import vm218 from '../../../fixtures/acme-lab/vm218_config.json'
import { cloudinit, cdrom, memory, net, newDisk, pci, processor, usb } from '../../lib/hw'
import { CdromForm, CloudInitForm, MemoryForm, NetForm, NewDiskForm, PciForm, ProcessorForm, RawDevice, UsbForm } from '.'

afterEach(cleanup)

/** Render `Form` with `start`; returns () => the current value. */
function harness(Form, start, props = {}) {
  let current = start
  function Host() {
    const [v, setV] = useState(start)
    current = v
    return h(Form, { value: v, onChange: setV, ...props })
  }
  render(h(Host))
  return () => current
}
const type = (el, text) => fireEvent.change(el, { target: { value: text } })

describe('ProcessorForm', () => {
  it('cores and a CPU flag → { cores, cpu }', () => {
    const was = processor.from(vm218)
    const get = harness(ProcessorForm, was, { choices: { cpuModels: [{ name: 'x86-64-v2-AES', vendor: 'default' }, { name: 'host', vendor: 'default' }], cpuFlags: [{ name: 'aes', description: 'AES' }] } })
    type(screen.getByTestId('hw-cores'), '6')
    expect(screen.getByText('6 vCPU in total')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Flag aes'), { target: { value: '+' } })
    expect(processor.diff(was, get()).changes).toEqual({ cores: 6, cpu: { type: 'x86-64-v2-AES', flags: ['+aes'] } })
  })
  it('keeps a CPU type the node does not list (shown as current)', () => {
    const was = { ...processor.from(vm218), type: 'Skylake-Server-v5' }
    harness(ProcessorForm, was, { choices: { cpuModels: [{ name: 'host' }] } })
    expect(screen.getByTestId('hw-cpu-type').value).toBe('Skylake-Server-v5')
    expect(screen.getByText('Skylake-Server-v5 (current)')).toBeTruthy()
  })
})

describe('MemoryForm', () => {
  it('shows the node bound; ballooning off hides the minimum', () => {
    const was = memory.from(vm218)
    const get = harness(MemoryForm, was, { ctx: { node: { node: 'node2', maxmem: 64 * 2 ** 30 } } })
    expect(screen.getByText(/node2 has 64 GiB/)).toBeTruthy()
    fireEvent.click(screen.getByLabelText(/Let the host reclaim/))
    expect(screen.queryByText('Minimum (MiB)')).toBeNull()
    expect(memory.diff(was, get()).changes).toEqual({ balloon: 0 })
  })
})

describe('NewDiskForm', () => {
  it('lists storages with free space; size → add_disks', () => {
    const storages = [{ storage: 'local-lvm', type: 'lvmthin', avail: 300 * 2 ** 30, total: 400 * 2 ** 30, active: 1, enabled: 1 }, { storage: 'san-vm', type: 'nfs', avail: 8 * 2 ** 40, total: 10 * 2 ** 40, active: 1, enabled: 1 }]
    const get = harness(NewDiskForm, newDisk.empty(storages), { choices: { imageStorages: storages } })
    expect(screen.getByRole('option', { name: 'local-lvm (lvmthin, 300 GiB free)' })).toBeTruthy()
    fireEvent.change(screen.getByTestId('hw-new-storage'), { target: { value: 'san-vm' } })
    type(screen.getByTestId('hw-new-size'), '40')
    expect(screen.getByText('8.0 TiB free of 10.0 TiB on san-vm')).toBeTruthy()
    expect(newDisk.diff(get(), { storages }).add_disks[0]).toMatchObject({ bus: 'scsi', storage: 'san-vm', size_gb: 40 })
  })
})

describe('NetForm', () => {
  it('bridges from the node, VLAN tag → net0; the MAC is kept by the API, not sent', () => {
    const was = net.from(vm218.net0)
    const bridges = [{ iface: 'vmbr0', bridge_vlan_aware: 1, bridge_vids: '2-4094' }]
    const get = harness(NetForm, was, { choices: { bridges } })
    expect(screen.getByText('VLAN-aware, VLANs 2-4094')).toBeTruthy()
    type(screen.getByTestId('hw-net-tag'), '20')
    expect(net.diff('net0', was, get(), { bridges }).changes).toEqual({ net0: { model: 'virtio', bridge: 'vmbr0', tag: 20 } })
  })
})

describe('CdromForm', () => {
  it('ISO storage then image', () => {
    const was = cdrom.from('none,media=cdrom')
    const isos = [{ volid: 'local:iso/ubuntu-26.04-live-server-amd64.iso', size: 3 * 2 ** 30 }]
    const get = harness(CdromForm, was, { choices: { isoStorages: [{ storage: 'local' }] }, isos })
    fireEvent.change(screen.getByTestId('hw-iso-storage'), { target: { value: 'local' } })
    fireEvent.change(screen.getByTestId('hw-iso'), { target: { value: isos[0].volid } })
    expect(cdrom.diff('ide2', was, get()).changes).toEqual({ ide2: { media: 'cdrom', iso: isos[0].volid } })
  })
})

describe('PciForm and UsbForm', () => {
  const mappingsPci = [{ id: 'gpu-render', map: ['node=node1,path=0000:41:00,id=10de:26b1'] }, { id: 'nic-x710', map: ['node=node2,path=0000:03:00.1,id=8086:1572'] }]
  it('offers only mappings with a device on this node', () => {
    const get = harness(PciForm, pci.from(''), { choices: { mappingsPci }, ctx: { nodeName: 'node1' } })
    expect(screen.queryByRole('option', { name: /nic-x710/ })).toBeNull()
    expect(screen.getByText(/1 mapping has no device on node1/)).toBeTruthy()
    fireEvent.change(screen.getByTestId('hw-pci-mapping'), { target: { value: 'gpu-render' } })
    const r = pci.diff('hostpci1', pci.from(''), get(), { mappings: mappingsPci, nodeName: 'node1' })
    expect(r.changes).toEqual({ hostpci1: { mapping: 'gpu-render' } })
    expect(r.warnings[0]).toMatch(/cannot live-migrate/)
  })
  it('USB: spice needs no mapping', () => {
    const get = harness(UsbForm, usb.from(''), { choices: { mappingsUsb: [] }, ctx: { nodeName: 'node4' } })
    fireEvent.change(screen.getByDisplayValue('Cluster mapping'), { target: { value: 'spice' } })
    expect(screen.queryByTestId('hw-usb-mapping')).toBeNull()
    expect(usb.diff('usb0', usb.from(''), get(), {}).changes).toEqual({ usb0: { spice: true } })
  })
  it("render1's raw 0000:41:00,pcie=1 is explained, not editable", () => {
    expect(vm290.hostpci0).toBe('0000:41:00,pcie=1')
    render(h(RawDevice, { k: 'hostpci0', host: '0000:41:00' }))
    expect(screen.getByTestId('hw-raw-device').textContent).toMatch(/Only root@pam can change raw device IDs/)
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(screen.queryByRole('combobox')).toBeNull()
  })
})

describe('CloudInitForm', () => {
  it('never shows the current password; a new one is sent write-only', () => {
    const was = cloudinit.from({ ...vm290, cipassword: undefined, cipassword_set: true }) // the API's shape (review L1)
    const get = harness(CloudInitForm, was)
    const pw = screen.getByTestId('hw-cipassword')
    expect(pw.type).toBe('password')
    expect(pw.value).toBe('')
    expect(screen.getByText(/A password is set\. It is never shown/)).toBeTruthy()
    type(pw, 'Fake-Pass-1')
    fireEvent.change(screen.getByTestId('hw-ip-mode-0'), { target: { value: 'dhcp' } })
    expect(cloudinit.diff(was, get()).changes).toEqual({ cipassword: 'Fake-Pass-1', ipconfig0: { ip: 'dhcp' } })
  })
  it('review L1: says a password is set and offers Remove, which sends only delete', () => {
    const was = cloudinit.from({ ...vm290, cipassword: undefined, cipassword_set: true })
    const get = harness(CloudInitForm, was)
    expect(screen.getByTestId('hw-cipassword').placeholder).toBe('•••••••• (unchanged)')
    fireEvent.click(screen.getByLabelText('Remove the password'))
    expect(cloudinit.diff(was, get())).toMatchObject({ changes: {}, delete: ['cipassword'] })
  })
  it('without a password: says so, no Remove', () => {
    harness(CloudInitForm, cloudinit.from(vm218))
    expect(screen.getByText(/No password set/)).toBeTruthy()
    expect(screen.queryByLabelText('Remove the password')).toBeNull()
  })
})
