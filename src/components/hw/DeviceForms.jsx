// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: PCI and USB devices through cluster mappings, and hotplug/tablet. Raw host devices (hostpci0: 0000:41:00)
// are shown read-only by the caller: only root@pam can change raw device IDs.
import { HOTPLUG, availableMappings } from '../../lib/hw'
import { CheckField, Field, SelectField } from './fields'
import { muted } from '../ui'

/** value: pci.from(''); choices.mappingsPci, ctx.nodeName. */
export function PciForm({ value, onChange, choices = {}, ctx = {} }) {
  const all = choices.mappingsPci ?? []
  const here = availableMappings(all, ctx.nodeName)
  return (
    <div className="space-y-3">
      <SelectField label="PCI mapping" value={value} k="mapping" onChange={onChange} testid="hw-pci-mapping"
        options={[['', here.length ? 'Choose…' : `No PCI mapping has a device on ${ctx.nodeName}`], ...here.map((m) => [m.id, `${m.id}${m.description ? ` · ${m.description}` : ''}`])]}
        hint={all.length > here.length ? `${all.length - here.length} mapping${all.length - here.length > 1 ? 's have' : ' has'} no device on ${ctx.nodeName} and ${all.length - here.length > 1 ? 'are' : 'is'} not offered. Mappings are created in Proxmox (Datacenter → Resource Mappings).` : 'Mappings are created in Proxmox (Datacenter → Resource Mappings).'} />
      <CheckField label="PCI Express" value={value} k="pcie" onChange={onChange} text="PCIe (q35 machine type)" />
      <CheckField label="ROM-Bar" value={value} k="rombar" onChange={onChange} text="Expose the device ROM" />
      <CheckField label="Primary GPU" value={value} k="x_vga" onChange={onChange} text="Use as the VM's primary display (x-vga)" />
    </div>
  )
}

/** value: usb.from(''); choices.mappingsUsb, ctx.nodeName. */
export function UsbForm({ value, onChange, choices = {}, ctx = {} }) {
  const here = availableMappings(choices.mappingsUsb ?? [], ctx.nodeName)
  return (
    <div className="space-y-3">
      <SelectField label="Kind" value={value} k="mode" onChange={onChange} options={[['mapping', 'Cluster mapping'], ['spice', 'SPICE redirection']]} width="w-48" />
      {value.mode === 'mapping' && (
        <SelectField label="USB mapping" value={value} k="mapping" onChange={onChange} testid="hw-usb-mapping"
          options={[['', here.length ? 'Choose…' : `No USB mapping has a device on ${ctx.nodeName}`], ...here.map((m) => [m.id, `${m.id}${m.description ? ` · ${m.description}` : ''}`])]} />
      )}
      <CheckField label="USB 3" value={value} k="usb3" onChange={onChange} text="USB 3 controller" />
    </div>
  )
}

/** value: devices.from(config). */
export function DevicesForm({ value, onChange }) {
  return (
    <div className="space-y-3">
      <Field label="Hotplug" hint="What can change while the VM runs. CPU and memory hotplug need NUMA and guest support.">
        <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1.5">
          {HOTPLUG.map((h) => (
            <label key={h} className="flex items-center gap-1.5">
              <input type="checkbox" className="h-4 w-4" checked={value.hotplug.includes(h)}
                onChange={(e) => onChange({ ...value, hotplug: HOTPLUG.filter((x) => (x === h ? e.target.checked : value.hotplug.includes(x))) })} />
              {h}
            </label>
          ))}
        </div>
      </Field>
      <CheckField label="Tablet" value={value} k="tablet" onChange={onChange} text="USB tablet for absolute mouse positioning (VNC console)" />
    </div>
  )
}

/** A raw host device, read-only. */
export function RawDevice({ k, host }) {
  return (
    <p className="text-sm" data-testid="hw-raw-device">
      <span className="font-mono">{k}</span> passes through the host device <span className="font-mono">{host}</span> directly, not through a cluster
      mapping. <span className={muted}>Only root@pam can change raw device IDs, so Overvisor shows it and leaves it unchanged when you save anything else.
      To manage it here, replace it with a mapping in Proxmox (Datacenter → Resource Mappings).</span>
    </p>
  )
}
