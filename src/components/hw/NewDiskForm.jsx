// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: a new disk. value: newDisk.empty(storages). choices.imageStorages: NodeStorage rows with free space.
import { CACHE_MODES, fmtGiB } from '../../lib/hw'
import { CheckField, SelectField, TextField } from './fields'

export const STORAGES_UNREAD = 'The storages could not be read.'

export default function NewDiskForm({ value, onChange, choices = {} }) {
  const storages = (choices.imageStorages ?? []).filter((s) => s.enabled !== 0)
  const st = storages.find((s) => s.storage === value.storage)
  return (
    <div className="space-y-3" data-testid="hw-new-disk">
      <SelectField label="Bus" value={value} k="bus" onChange={onChange} options={[['scsi', 'SCSI'], ['virtio', 'VirtIO block'], ['sata', 'SATA'], ['ide', 'IDE']]} width="w-40" testid="hw-new-bus" />
      <SelectField label="Storage" value={value} k="storage" onChange={onChange} testid="hw-new-storage"
        options={[['', 'Choose…'], ...storages.map((s) => [s.storage, `${s.storage} (${s.type}${Number.isFinite(s.avail) ? `, ${fmtGiB(s.avail)} free` : ''}${s.active ? '' : ', inactive'})`])]}
        hint={choices.imageStorages === null ? STORAGES_UNREAD : st && Number.isFinite(st.avail) ? `${fmtGiB(st.avail)} free of ${fmtGiB(st.total)} on ${st.storage}` : null} />
      <TextField label="Size (GiB)" value={value} k="size_gb" onChange={onChange} width="w-28" inputMode="numeric" testid="hw-new-size" />
      <SelectField label="Format" value={value} k="format" onChange={onChange} options={[['', "Storage's default"], 'raw', 'qcow2', 'vmdk']} width="w-40" />
      <SelectField label="Cache" value={value} k="cache" onChange={onChange} options={[['', 'Default (no cache)'], ...CACHE_MODES]} width="w-48" />
      <CheckField label="Discard" value={value} k="discard" onChange={onChange} text="Pass TRIM to the storage" />
      <CheckField label="IO thread" value={value} k="iothread" onChange={onChange} disabled={!['virtio', 'scsi'].includes(value.bus)} text="Its own IO thread" />
      <CheckField label="SSD emulation" value={value} k="ssd" onChange={onChange} disabled={value.bus === 'virtio'} text="Show the guest an SSD" />
      <CheckField label="Backup" value={value} k="backup" onChange={onChange} text="Include in backups" />
    </div>
  )
}
