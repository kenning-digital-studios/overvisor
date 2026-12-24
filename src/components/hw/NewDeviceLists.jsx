// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01 (L2): the New VM page's disk and network lists. Each row is VM-01's own form (NewDiskForm, NetForm) on
// VM-01's models (newDisk, net in src/lib/hw.js), so a new VM's disk or NIC is edited, checked and sent exactly like
// one added on a VM's Hardware section; the API builds both with the same functions (app/hardware.py).
import { Plus, Trash2 } from 'lucide-react'
import { net, newDisk } from '../../lib/hw'
import { btnNeutral, focusRing, muted } from '../ui'
import { Notes } from './fields'
import NetForm from './NetForm'
import NewDiskForm from './NewDiskForm'

const row = 'space-y-3 rounded-lg p-3 ring-1 ring-slate-200 dark:ring-white/10'

function RowHead({ title, onRemove, label }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <h3 className="text-sm font-semibold">{title}</h3>
      <button type="button" className={`${btnNeutral} px-2`} aria-label={label} onClick={onRemove}><Trash2 aria-hidden="true" className="h-4 w-4" /></button>
    </div>
  )
}

/** storages: VM-01's imageStorages shape ({storage, type, avail, total, active, enabled}). */
export function NewDiskList({ disks, onChange, storages, max = 16, note = null }) {
  const set = (i, v) => onChange(disks.map((d, j) => (j === i ? v : d)))
  return (
    <div className="space-y-3" data-testid="disk-list-edit">
      {disks.map((d, i) => (
        <fieldset key={i} id={`disk${i}`} className={`${row} scroll-mt-24`} data-testid="disk-row">
          <legend className="sr-only">Disk {i + 1}</legend>
          <RowHead title={`Disk ${i + 1}`} label={`Remove disk ${i + 1}`} onRemove={() => onChange(disks.filter((_, j) => j !== i))} />
          <NewDiskForm value={d} onChange={(v) => set(i, v)} choices={{ imageStorages: storages }} />
          <Notes result={newDisk.diff(d, { storages })} />
        </fieldset>
      ))}
      <button type="button" className={btnNeutral} onClick={() => onChange([...disks, newDisk.empty(storages)])} disabled={disks.length >= max} data-testid="disk-add">
        <Plus aria-hidden="true" className="h-4 w-4" />Add disk
      </button>
      {note && <p className={`text-xs ${muted}`}>{note}</p>}
    </div>
  )
}

/** bridges: VM-01's Bridge rows ({iface, bridge_vlan_aware, bridge_vids, comments, …}). */
export function NewNicList({ nets, onChange, bridges, max = 8 }) {
  const set = (i, v) => onChange(nets.map((n, j) => (j === i ? v : n)))
  return (
    <div className="space-y-3" data-testid="nic-list-edit">
      {nets.map((n, i) => (
        <fieldset key={i} id={`net${i}`} className={`${row} scroll-mt-24`} data-testid="nic-row">
          <legend className="sr-only">Network device {i + 1}</legend>
          <RowHead title={`net${i}`} label={`Remove network device ${i + 1}`} onRemove={() => onChange(nets.filter((_, j) => j !== i))} />
          <NetForm value={n} onChange={(v) => set(i, v)} choices={{ bridges }} />
          <Notes result={net.diff(`net${i}`, {}, n, { bridges })} />
        </fieldset>
      ))}
      <button type="button" className={`${btnNeutral} ${focusRing}`} onClick={() => onChange([...nets, { ...net.empty(bridges), firewall: false }])} disabled={nets.length >= max} data-testid="nic-add">
        <Plus aria-hidden="true" className="h-4 w-4" />Add network device
      </button>
    </div>
  )
}
