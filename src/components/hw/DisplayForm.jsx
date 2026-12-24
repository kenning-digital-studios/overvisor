// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: display and serial ports, and the guest agent. value: display.from(config) / agent.from(config).
import { VGA_TYPES } from '../../lib/hw'
import { CheckField, Field, SelectField, TextField } from './fields'

export function DisplayForm({ value, onChange }) {
  return (
    <div className="space-y-3">
      <SelectField label="Display" value={value} k="vga" onChange={onChange} options={[['', 'Default (std, or serial0 when the guest has one)'], ...VGA_TYPES]} testid="hw-vga" />
      <TextField label="Display memory (MiB)" value={value} k="memory" onChange={onChange} width="w-24" inputMode="numeric" placeholder="default" />
      <Field label="Serial ports" hint="A socket on the host (qm terminal / xterm.js console). Host serial devices are root@pam only.">
        <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1.5">
          {value.serial.map((on, i) => (
            <label key={i} className="flex items-center gap-1.5">
              <input type="checkbox" className="h-4 w-4" checked={on} disabled={value.serialValues[i] !== null && value.serialValues[i] !== 'socket'}
                onChange={(e) => onChange({ ...value, serial: value.serial.map((x, j) => (j === i ? e.target.checked : x)) })} />
              serial{i}{value.serialValues[i] && value.serialValues[i] !== 'socket' ? ` (${value.serialValues[i]}, root only)` : ''}
            </label>
          ))}
        </div>
      </Field>
    </div>
  )
}

export function AgentForm({ value, onChange }) {
  return (
    <div className="space-y-3">
      <CheckField label="Guest agent" value={value} k="enabled" onChange={onChange} text="Use the QEMU guest agent (install qemu-guest-agent in the VM)" testid="hw-agent" />
      <CheckField label="Freeze filesystems" value={value} k="freeze_fs" onChange={onChange} text="Freeze for consistent backups, snapshots and clones" />
      <CheckField label="Trim after move" value={value} k="fstrim_cloned_disks" onChange={onChange} text="Run fstrim after moving a disk or migrating" />
      <SelectField label="Type" value={value} k="type" onChange={onChange} options={[['virtio', 'VirtIO'], ['isa', 'ISA']]} width="w-32" />
    </div>
  )
}
