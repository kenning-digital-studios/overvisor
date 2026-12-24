// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01: a CD/DVD drive. value: cdrom.from(configValue). choices.isoStorages; isos: the chosen storage's ISOs
// (loaded by the caller: VmHardware.jsx uses getIsos).
import { fmtGiB } from '../../lib/hw'
import { SelectField } from './fields'

export default function CdromForm({ value, onChange, choices = {}, isos = null }) {
  const storages = choices.isoStorages ?? []
  return (
    <div className="space-y-3">
      <SelectField label="ISO storage" value={value} k="storage" onChange={(v) => onChange({ ...v, iso: v.storage === value.storage ? v.iso : '' })} width="w-48" testid="hw-iso-storage"
        options={[['', 'No disc (empty drive)'], ...storages.map((s) => [s.storage, s.storage])]} />
      {value.storage && (
        <SelectField label="ISO image" value={value} k="iso" onChange={onChange} testid="hw-iso" width="w-96"
          options={[['', isos === null ? 'Loading…' : isos.length ? 'Choose…' : 'No ISOs on this storage'], ...(value.iso && !(isos ?? []).some((i) => i.volid === value.iso) ? [[value.iso, `${value.iso.split('/').pop()} (current)`]] : []),
            ...(isos ?? []).map((i) => [i.volid, `${i.volid.split('/').pop()}${i.size ? ` (${fmtGiB(i.size) === '0 GiB' ? `${Math.round(i.size / 2 ** 20)} MiB` : fmtGiB(i.size)})` : ''}`])]} />
      )}
    </div>
  )
}
