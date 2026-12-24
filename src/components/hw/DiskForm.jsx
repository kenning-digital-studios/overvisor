// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: an existing disk's options. value: disk.from(configValue). Resize, move and detach are actions in the row
// (VmHardware.jsx), not form fields: they are their own Proxmox calls.
import { CACHE_MODES } from '../../lib/hw'
import { CheckField, SelectField } from './fields'

export default function DiskForm({ value, onChange, bus }) {
  return (
    <div className="space-y-3">
      <SelectField label="Cache" value={value} k="cache" onChange={onChange} options={[['', 'Default (no cache)'], ...CACHE_MODES]} testid="hw-disk-cache" />
      <CheckField label="Discard" value={value} k="discard" onChange={onChange} text="Pass TRIM to the storage (frees space on thin storage)" />
      <CheckField label="IO thread" value={value} k="iothread" onChange={onChange} disabled={!['virtio', 'scsi'].includes(bus)} text="Its own IO thread (virtio, or SCSI with VirtIO SCSI single)" />
      <CheckField label="SSD emulation" value={value} k="ssd" onChange={onChange} disabled={bus === 'virtio'} text="Show the guest an SSD (not on virtio)" />
      <CheckField label="Backup" value={value} k="backup" onChange={onChange} text="Include in backups" />
    </div>
  )
}
