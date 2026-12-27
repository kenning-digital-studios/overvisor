// SPDX-License-Identifier: AGPL-3.0-or-later
// VM-01's hardware editing, inside UI-02's side panel. One instance shows a scope of the VM's hardware rows (one
// Edit Settings item: Processor, Storage, Network, …; one Add hardware item; one row's action from the Hardware tab;
// or everything pending) and edits them exactly as VM-01 did:
// - a row expands into its form (src/components/hw/); a single open form has Save/Cancel in the panel's sticky footer,
//   and with two or more edited rows one "Review N changes" bar saves them together, in one request;
// - every change goes through ops.setHardware & co. (ACT-01's audited write path) with the config's digest, so two
//   edits cannot overwrite each other: a 409 reloads and says what changed, the open edits are kept;
// - values that wait for a restart show old → new with the "pending" chip, Restart now and Revert;
// - the boot disk, the last NIC and destroying an unused disk keep the typed name, now inside the panel.
import { MoreHorizontal, Plus, RotateCcw } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { getBridges, getCpuFlags, getCpuModels, getIsos, getMachines, getMappings, getStorageFor, ops } from '../data'
import {
  GROUPS, agent, boot, bootDisk, cdrom, changedKeys, cloudinit, describeResult, devices, disk, display, firmware, fmtGiB, hardwareBody,
  hardwareRows, hasChanges, memory, mergeResults, needsTypedConfirm, net, newDisk, parseProps, pci, pendingOf,
  processor, sizeGiB, splitKey, usb,
} from '../lib/hw'
import { invalidate } from '../lib/invalidate'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { freeKey } from '../lib/vmMenus'
import { ConfirmForm } from './ConfirmDialog'
import { SlotFooter } from './FooterSlot'
import { GatedButton, SubmitButton, focusFirstProblem, useWriteGate } from './Gated'
import { STORAGES_UNREAD } from './hw/NewDiskForm'
import InlineConfirm from './InlineConfirm'
import Menu from './Menu'
import { usePanel, usePanelUp } from './SidePanel'
import {
  AgentForm, BootForm, CdromForm, CloudInitForm, DevicesForm, DiskForm, DisplayForm, FirmwareForm, MemoryForm, NetForm, NewDiskForm,
  Notes, PciForm, ProcessorForm, RawDevice, SelectField, UsbForm,
} from './hw'
import { btnNeutral, btnPrimary, input, muted } from './ui'
import { useRunTask } from './VmActions'

/** The lists the forms choose from, loaded once when an admin first opens a form. */
function useHwChoices(node, enabled, load) {
  const [choices, setChoices] = useState(null)
  useEffect(() => {
    if (!enabled || choices) return
    let live = true
    load(node).then((c) => { if (live) setChoices({ ...c, nodeName: node }) })
    return () => { live = false }
  }, [node, enabled, choices, load])
  return choices
}

/** A list the forms choose from; empty when it could not be read. */
const listOrNone = (p) => p.then((v) => v ?? [], () => [])
/** The bridges and storages: null when they could not be read, so that no form says that one is missing. */
export const listOrNull = (p) => p.then((v) => v ?? [], () => null)
async function vmChoices(node) {
  const take = listOrNone
  const [cpuModels, cpuFlags, machines, bridges, mappingsPci, mappingsUsb, imageStorages, isoStorages] = await Promise.all([
    take(getCpuModels(node)), take(getCpuFlags(node)), take(getMachines(node)), listOrNull(getBridges(node)), take(getMappings('pci', node)),
    take(getMappings('usb', node)), listOrNull(getStorageFor(node, 'images')), listOrNull(getStorageFor(node, 'iso'))])
  return { cpuModels, cpuFlags, machines, bridges, mappingsPci, mappingsUsb, imageStorages, isoStorages }
}

/** How each row kind is edited: its form state from the config, its diff, and its form. */
function modelOf(row, config, nodeName) {
  const k = row.key
  switch (row.kind) {
    case 'processor': return { from: () => processor.from(config), diff: (w, n, c) => processor.diff(w, n, c), Form: ProcessorForm }
    case 'memory': return { from: () => memory.from(config), diff: (w, n, c) => memory.diff(w, n, c), Form: MemoryForm }
    case 'disk': return { from: () => disk.from(config[k]), diff: (w, n) => disk.diff(k, w, n), Form: (p) => <DiskForm {...p} bus={splitKey(k)[0]} /> }
    case 'net': return { from: () => net.from(config[k]), diff: (w, n, c) => net.diff(k, w, n, c), Form: NetForm }
    case 'cdrom': return row.cloudinit ? null : { from: () => cdrom.from(config[k]), diff: (w, n) => cdrom.diff(k, w, n), Form: CdromWithIsos }
    case 'boot': return { from: () => boot.from(config), diff: (w, n) => boot.diff(w, n), Form: (p) => <BootForm {...p} labels={bootLabels(config)} /> }
    case 'firmware': return { from: () => firmware.from(config), diff: (w, n, c) => firmware.diff(w, n, { ...c, config }), Form: FirmwareForm }
    case 'hostpci': return row.raw ? null : { from: () => pci.from(config[k]), diff: (w, n, c) => pci.diff(k, w, n, { mappings: c.mappingsPci, nodeName, machine: parseProps(config.machine, 'type').type ?? '' }), Form: PciForm }
    case 'usb': return row.raw ? null : { from: () => usb.from(config[k]), diff: (w, n, c) => usb.diff(k, w, n, { mappings: c.mappingsUsb, nodeName }), Form: UsbForm }
    case 'devices': return { from: () => devices.from(config), diff: (w, n) => devices.diff(w, n), Form: DevicesForm }
    case 'display': return { from: () => display.from(config), diff: (w, n) => display.diff(w, n), Form: DisplayForm }
    case 'agent': return { from: () => agent.from(config), diff: (w, n) => agent.diff(w, n), Form: AgentForm }
    case 'cloudinit': return { from: () => cloudinit.from(config), diff: (w, n) => cloudinit.diff(w, n), Form: CloudInitForm }
    default: return null
  }
}

function bootLabels(config) {
  const out = {}
  for (const k of Object.keys(config)) {
    const s = splitKey(k)
    if (s && ['scsi', 'virtio', 'sata', 'ide', 'net'].includes(s[0])) out[k] = String(config[k]).split(',')[0]
  }
  return out
}

/** CD/DVD form with the chosen storage's ISO list. */
function CdromWithIsos(props) {
  const st = props.value.storage
  const node = props.choices?.nodeName
  const isos = useAsync(() => (st && node ? getIsos(node, st) : Promise.resolve([])), [st, node])
  return <CdromForm {...props} isos={st ? (isos.loading && !isos.data ? null : isos.data ?? []) : []} />
}

const storageOptions = (choices) => [['', 'Choose…'], ...(choices?.imageStorages ?? []).map((s) => s.storage)]

/** "Add …": what each creates and how. */
export const ADDERS = {
  disk: { label: 'Add hard disk', make: (c) => newDisk.empty(c?.imageStorages ?? []), diff: (w, n, c) => newDisk.diff(n, { storages: c.imageStorages }), Form: NewDiskForm },
  net: {
    label: 'Add network device',
    make: (c) => net.empty(c?.bridges ?? []),
    diff: (w, n, c, config) => { const key = freeKey(config, 'net'); return net.diff(key, {}, n, c) },
    Form: NetForm,
  },
  cdrom: {
    label: 'Add CD/DVD drive', make: () => ({ storage: '', iso: '' }),
    diff: (w, n, c, config) => {
      const key = freeKey(config, 'ide', 2) ?? freeKey(config, 'sata')
      return { changes: { [key]: { media: 'cdrom', iso: n.iso || null } }, delete: [], add_disks: [], errors: key ? [] : ['No free IDE or SATA slot'], warnings: [] }
    },
    Form: CdromWithIsos,
  },
  cloudinit: {
    label: 'Add cloud-init drive', make: (c) => ({ storage: c?.imageStorages?.find((s) => s.active)?.storage ?? '' }),
    diff: (w, n, c, config) => {
      const key = freeKey(config, 'ide', 2) ?? freeKey(config, 'scsi')
      return { changes: { [key]: { media: 'cloudinit', storage: n.storage } }, delete: [], add_disks: [], errors: n.storage ? [] : ['Choose a storage'], warnings: [] }
    },
    Form: ({ value, onChange, choices }) => <SelectField label="Storage" value={value} k="storage" onChange={onChange} options={storageOptions(choices)} />,
  },
  efidisk0: {
    label: 'Add EFI disk', make: (c) => ({ storage: c?.imageStorages?.find((s) => s.active)?.storage ?? '', efitype: '4m', pre_enrolled_keys: true }),
    diff: (w, n) => ({ changes: { efidisk0: { storage: n.storage, efitype: n.efitype, pre_enrolled_keys: n.pre_enrolled_keys } }, delete: [], add_disks: [], errors: n.storage ? [] : ['Choose a storage'], warnings: [] }),
    Form: ({ value, onChange, choices }) => (
      <div className="space-y-3">
        <SelectField label="Storage" value={value} k="storage" onChange={onChange} options={storageOptions(choices)} />
        <SelectField label="Type" value={value} k="efitype" onChange={onChange} options={[['4m', '4m (Secure Boot capable)'], ['2m', '2m (legacy)']]} width="w-56" />
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" className="h-4 w-4" checked={value.pre_enrolled_keys} onChange={(e) => onChange({ ...value, pre_enrolled_keys: e.target.checked })} />Pre-enroll Microsoft and distribution keys (Secure Boot on)</label>
      </div>
    ),
  },
  tpmstate0: {
    label: 'Add TPM', make: (c) => ({ storage: c?.imageStorages?.find((s) => s.active)?.storage ?? '', version: 'v2.0' }),
    diff: (w, n) => ({ changes: { tpmstate0: { storage: n.storage, version: n.version } }, delete: [], add_disks: [], errors: n.storage ? [] : ['Choose a storage'], warnings: [] }),
    Form: ({ value, onChange, choices }) => (
      <div className="space-y-3">
        <SelectField label="Storage" value={value} k="storage" onChange={onChange} options={storageOptions(choices)} />
        <SelectField label="Version" value={value} k="version" onChange={onChange} options={[['v2.0', 'v2.0 (Windows 11)'], ['v1.2', 'v1.2']]} width="w-48" hint="Cannot be changed later." />
      </div>
    ),
  },
  hostpci: {
    label: 'Add PCI device', make: () => pci.from(''),
    diff: (w, n, c, config, nodeName) => pci.diff(freeKey(config, 'hostpci'), {}, n, { mappings: c.mappingsPci, nodeName, machine: parseProps(config.machine, 'type').type ?? '' }),
    Form: PciForm,
  },
  usb: {
    label: 'Add USB device', make: () => usb.from(''),
    diff: (w, n, c, config, nodeName) => usb.diff(freeKey(config, 'usb'), {}, n, { mappings: c.mappingsUsb, nodeName }),
    Form: UsbForm,
  },
  // UI-02: Add hardware → Serial port. The same change as ticking a serial port in Display & serial (a socket).
  serial: {
    label: 'Add serial port', make: () => ({ confirmed: true }),
    diff: (w, n, c, config) => {
      const key = freeKey(config, 'serial')
      return { changes: key ? { [key]: 'socket' } : {}, delete: [], add_disks: [], errors: key ? [] : ['All four serial ports are in use'], warnings: [] }
    },
    Form: ({ ctx }) => {
      const key = freeKey(ctx.config ?? {}, 'serial')
      return <p className="text-sm" data-testid="hw-serial-new">Adds <span className="font-mono font-semibold">{key ?? '—'}</span>: a socket on the host, for the serial console (qm terminal, xterm.js). Host serial devices are root@pam only.</p>
    },
  },
}

function PendingChip() {
  return <span data-testid="pending-chip" className="inline-flex items-center rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-900 ring-1 ring-inset ring-amber-600/30 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30">pending — applies at next restart</span>
}

/** "cores: 4 → 6" lines for a row's pending keys. */
function PendingLines({ keys, pending, wrap }) {
  return (
    <ul className="mt-1 space-y-0.5 text-xs" data-testid="pending-lines">
      {keys.map((k) => {
        const p = pending[k]
        return (
          <li key={k} className={wrap}>
            <span className="font-mono font-medium">{k}</span>{': '}
            {p.secret ? <span>{p.delete ? 'removed' : 'changed'} (not shown)</span>
              : p.delete ? <><span className="font-mono">{p.value ?? '—'}</span> → <span className="font-semibold">removed</span></>
                : <><span className={`font-mono line-through decoration-1 ${muted}`}>{p.value ?? 'unset'}</span> → <span className="font-mono font-semibold">{p.pending}</span></>}
          </li>
        )
      })}
    </ul>
  )
}

/** The actions a row offers (besides Edit): [kind, label, testid, danger]. Raw devices offer none. */
export function rowActionList(row) {
  switch (row.kind) {
    case 'disk': return [['resize', 'Resize…', 'disk-resize'], ['move', 'Move…', 'disk-move'], ['detach', 'Detach…', 'disk-detach', true]]
    case 'unused': return [['destroy', 'Destroy…', 'disk-destroy', true]]
    case 'special': return [['remove', 'Remove…', 'row-remove', true]]
    case 'net': return [['remove', 'Remove…', 'row-remove', true]]
    case 'cdrom': return row.cloudinit ? [['regen', 'Regenerate…', 'ci-regenerate'], ['remove', 'Remove…', 'row-remove', true]] : [['remove', 'Remove…', 'row-remove', true]]
    case 'hostpci': case 'usb': return row.raw ? [] : [['remove', 'Remove…', 'row-remove', true]]
    default: return []
  }
}

/** What takes a waiting change of its row with it: as Save and Revert, not while the pending list is of another config (`kit.wait`). */
const waits = (kind) => kind === 'remove' || kind === 'detach'

/** Which rows a scope shows. */
export function rowsInScope(rows, scope) {
  if (scope.pendingOnly) return rows
  if (scope.rows) return rows.filter((r) => scope.rows.includes(r.id))
  if (scope.groups) {
    return rows.filter((r) => {
      if (scope.filter === 'no-cloudinit' && r.cloudinit) return false
      if (scope.filter === 'cloudinit') return r.group === 'cloudinit' || (r.kind === 'cdrom' && r.cloudinit)
      return scope.groups.includes(r.group)
    })
  }
  return []
}

/**
 * What this component edits: a VM's hardware here, a container's resources in ct/ctKit.jsx (LXC-01). Its rows, their forms and
 * actions, the body and the routes, and the words that differ.
 */
const VM_KIT = {
  word: 'VM', wrap: 'break-all', rowsOf: (config) => hardwareRows(config), modelOf, adders: ADDERS, actions: rowActionList, actionReason: () => null, revertReason: () => null,
  choices: vmChoices, typed: needsTypedConfirm, body: hardwareBody, describe: describeResult, change: 'hardware change',
  readOnly: (template) => (template ? 'Template: hardware is read-only' : null),
  ops: { set: ops.setHardware, resize: ops.resizeDisk, move: ops.moveDisk, detach: ops.detachDisk, power: ops.power,
    // the VM's two routes that take no digest
    revert: (node, vmid, keys) => ops.revertPending(node, vmid, keys), destroy: (node, vmid, k, { confirm }) => ops.destroyDisk(node, vmid, k, { confirm }) },
  running: 'The VM is running: what cannot be hot-plugged applies at the next restart and shows as pending.',
  restartNote: 'They apply when the VM restarts (a reboot from the guest is not enough; Restart now does a full restart).',
  restartEffect: 'Reboots the VM (ACPI) so the pending changes apply.',
  resizeEffect: 'Disks only grow: Proxmox refuses to shrink one. Extend the partition and filesystem in the guest afterwards.',
  moveEffect: 'Copies the disk while the VM keeps running.', disk: 'disk',
  detached: (k) => ({ tone: 'ok', title: `Detached ${k}` }),
  destroyLabel: 'Destroy disk', destroyed: (k, name) => `Destroyed ${k} of ${name}`,
  detach: (vm, config, k) => {
    const isBoot = bootDisk(config) === k
    return {
      typed: isBoot, danger: isBoot,
      summary: <><p className="font-semibold">{isBoot ? `${k} is the boot disk: the VM will not boot without it.` : `${k} is removed from the VM.`}</p><p>The volume is kept as an unused disk; destroy it there to free the space.{vm.status === 'running' ? ' If the guest uses it, unmount it first.' : ''}</p></>,
    }
  },
}

/**
 * @param {{ vm: any, config: any, nodeInfo: any, template: boolean, pending: Record<string, any>, kit?: any,
 *   onStale?: (stale: null|{ base: any, said: string|null, kept: boolean }) => void,  a container's: a confirmation closed because the
 *     config had changed (the page says so, since the row may be gone); null: another one is opened
 *   scope: { groups?: string[], rows?: string[], open?: string[], filter?: string, action?: string, adder?: string,
 *     pendingOnly?: boolean, review?: boolean }, links?: Array<[string, string]>, onLink?: (panel: string) => void,
 *   edits?: Record<string, any>, setEdits?: Function }} props
 */
export default function VmHardware({ vm, config, nodeInfo, template, pending, scope, links = [], onLink, edits: heldEdits, setEdits: setHeldEdits, kit = VM_KIT, onStale }) {
  const gate = useWriteGate()
  const run = useRunTask()
  const panel = usePanel()
  // rowId → form state (an open row). Review M4: the VM page holds them (props), so a row edited in one group's panel
  // is still there in the next one, and one review saves them all in one request, as VM-01 did.
  const [localEdits, setLocalEdits] = useState({})
  const edits = heldEdits ?? localEdits
  const setEdits = setHeldEdits ?? setLocalEdits
  const [busy, setBusy] = useState(null)
  const [rowError, setRowError] = useState({})
  const [confirm, setConfirm] = useState(null) // { summary, confirmName, label, danger, run }
  const [action, setAction] = useState(null) // { rowId, kind: 'resize'|'move'|'restart' }
  const [conflict, setConflict] = useState(null) // { base: config } after a 409, until the new config is in
  const [conflictKeys, setConflictKeys] = useState(null)
  const [saved, setSaved] = useState(null) // a line after a save: what happened
  const writable = gate.allowed && !template
  const choices = useHwChoices(vm.node, writable && (Object.keys(edits).length > 0 || !!action), kit.choices) ?? {}
  const rows = useMemo(() => (config ? kit.rowsOf(config) : []), [config, kit])
  const started = useRef(false)

  // After a conflict: once the reloaded config is in, say which keys changed meanwhile.
  useEffect(() => {
    if (conflict && config && config.digest !== conflict.base.digest) {
      setConflictKeys(changedKeys(conflict.base, config))
      setConflict(null)
    }
  }, [config, conflict])

  const ctx = { node: nodeInfo, ...choices, config }
  const reason = kit.readOnly(template)

  const modelFor = (id) => {
    if (id.startsWith('add:')) {
      const a = kit.adders[id.slice(4)]
      return { from: () => a.make(choices), diff: (w, n, c) => a.diff(w, n, c, config, vm.node), Form: a.Form }
    }
    const row = rows.find((r) => r.id === id)
    return row ? kit.modelOf(row, config, vm.node) : null
  }
  // Add rows start with the first storage/bridge once the lists are in.
  const baseline = useRef({})
  for (const id of Object.keys(edits)) if (id.startsWith('add:') && !(id in baseline.current)) baseline.current[id] = JSON.stringify(edits[id])
  useEffectOnChoices(choices, edits, setEdits, modelFor, baseline)

  // The panel opens on its form: the scope's rows to open, the adder, or the row action. Remove and Detach wait first where they must.
  const startWaits = !!kit.wait && waits(scope.action)
  useEffect(() => {
    if (started.current || !config || !writable || startWaits) return
    started.current = true
    const ids = [...(scope.open ?? []), ...(scope.adder ? [`add:${scope.adder}`] : [])]
    const next = {}
    for (const id of ids) { const m = modelFor(id); if (m) next[id] = m.from() }
    // a row already edited (held from another panel) keeps its edit
    if (Object.keys(next).length) setEdits((e) => ({ ...next, ...e }))
    if (scope.action && scope.rows?.length === 1) {
      const row = rows.find((r) => r.id === scope.rows[0])
      if (row) startAction(row, scope.action)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config, writable, startWaits])

  // A new device's form counts as an edit once it differs from the defaults it opened with (an Add panel opened and
  // left untouched has nothing to lose).
  const touched = (id) => !id.startsWith('add:') || JSON.stringify(edits[id]) !== baseline.current[id]
  const dirtyList = Object.keys(edits).map((id) => [id, resultOf(id)]).filter(([id, r]) => r && hasChanges(r) && touched(id))
  // The panel's dirty guard follows the forms (an edit undone by hand is clean again).
  // Typing anywhere in the panel marks it dirty (SidePanel's onInput); when an action form (resize, move, a confirm)
  // opens or closes, the flag follows the open edits again, so a finished resize does not ask "discard?" on close.
  // Row edits can be kept for one Save across groups ("Keep for one Save"); a new device's form cannot (it belongs to
  // its Add panel). "Discard" drops every hardware edit, as "Discard all" does.
  const keepable = dirtyList.length > 0 && dirtyList.every(([id]) => !id.startsWith('add:'))
  useEffect(() => {
    panel?.setDirty(dirtyList.length > 0, { keepable, onDiscard: () => setEdits({}) })
  }, [dirtyList.length, keepable, action, confirm]) // eslint-disable-line react-hooks/exhaustive-deps
  // Leaving this panel: keep only the row edits that change something (an opened, untouched form closes).
  const dirtyIds = useRef([])
  dirtyIds.current = dirtyList.map(([id]) => id).filter((id) => !id.startsWith('add:'))
  useEffect(() => () => {
    if (setHeldEdits) setHeldEdits((e) => Object.fromEntries(Object.entries(e).filter(([id]) => dirtyIds.current.includes(id))))
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // Review L5: a confirmation replaces the panel's content; after Back (cancel) focus returns to the control that
  // opened it (the row's ⋯ menu, a Revert button): a new element once the rows render again, found by its test id.
  const returnTo = useRef(null)
  const openConfirm = (c) => {
    const a = document.activeElement
    const host = a instanceof Element ? a.closest('[data-testid^="hw-row-"], [data-testid="pending-bar"]') : null
    returnTo.current = host && a.getAttribute('data-testid') ? { host: host.getAttribute('data-testid'), el: a.getAttribute('data-testid') } : null
    onStale?.(null)
    setConfirm(onStale ? { ...c, run: () => c.run().catch((err) => stale(err, !!c.edits)) } : c)
  }
  // A container's confirmation (LXC-01, B.1): its text and its digest are of the config it was opened on. When that has changed it closes,
  // and the person chooses again from what is there now.
  const stale = (err, kept = false) => {
    if (err?.code !== 'conflict') throw err
    setConflict(null)
    invalidate({ vmid: vm.vmid, node: vm.node })
    onStale({ base: config, said: err.body?.digest ? null : err.message, kept })
  }
  const wasConfirm = useRef(false)
  useEffect(() => {
    if (confirm) { wasConfirm.current = true; return }
    if (!wasConfirm.current) return
    wasConfirm.current = false
    const t = returnTo.current
    returnTo.current = null
    if (!t) return
    const root = document.querySelector('[data-testid="side-panel"]') ?? document
    const el = root.querySelector(`[data-testid="${t.host}"] [data-testid="${t.el}"]`)
    if (el instanceof HTMLElement) el.focus()
  }, [confirm])

  // Decided 20:55: Cancel and Esc close the whole panel. A view opened inside a list panel (Storage → scsi0 → Edit, a
  // row's Resize or Detach, a Revert confirm) goes up one level only by the header's "‹ Storage" link, with focus back
  // on that row's ⋯ menu. A panel that is itself one row (hw-*, a deep link) or one group's form has no level above.
  const openedHere = useRef(new Set())
  const isList = !!(scope.groups || scope.review || scope.pendingOnly)
  const formsHere = [...openedHere.current].filter((id) => edits[id])
  const focusRowMenu = (rowId) => setTimeout(() => {
    const root = document.querySelector('[data-testid="side-panel"]') ?? document
    const el = root.querySelector(`[data-testid="hw-row-${rowId}"] [data-testid="row-menu"]`)
    if (el instanceof HTMLElement) el.focus()
  }, 0)
  usePanelUp(isList && (!!confirm || !!action || formsHere.length > 0), () => {
    if (confirm) { setConfirm(null); return }  // L5's effect puts focus back where the confirm came from
    if (action) { const r = action.rowId; setAction(null); focusRowMenu(r); return }
    const ids = formsHere
    const goUp = () => { ids.forEach(close); ids.forEach((id) => openedHere.current.delete(id)); if (ids[0]) focusRowMenu(ids[0]) }
    const dirtyHere = ids.some((id) => { const r = resultOf(id); return r && hasChanges(r) })
    // an edited form asks first; "Keep for one Save" is not offered: going up closes the form
    if (dirtyHere && panel) panel.guard(goUp, { noKeep: true })
    else goUp()
  })

  if (!config) return <p className={`text-sm ${muted}`}>The {kit.word} configuration could not be read.</p>

  // The form as it is now: a container's keeps up with a config that was read again (ct/ctKit.jsx).
  function valueOf(id, m = modelFor(id)) { return m?.current ? m.current(edits[id]) : edits[id] }
  function resultOf(id) {
    const m = modelFor(id)
    if (!m || !edits[id]) return null
    return m.diff(id.startsWith('add:') ? null : m.from(), valueOf(id, m), ctx)
  }

  const openRow = (id) => {
    started.current = true  // something else was chosen while the panel's own action waited
    const m = modelFor(id)
    if (m) setEdits((e) => ({ ...e, [id]: m.from() }))
    if (m && isList) openedHere.current.add(id)
    setSaved(null)
  }
  const close = (id) => { setEdits(({ [id]: _, ...rest }) => rest); setRowError(({ [id]: _, ...rest }) => rest) }

  /** Send a PUT /hardware; handle the task, the conflict, the refusal. */
  const send = async (body, label, ids) => {
    try {
      const out = await kit.ops.set(vm.node, vm.vmid, body)
      if (out?.upid) await run(Promise.resolve(out), { label, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
      else { toast({ tone: 'ok', title: `Saved: ${label}` }); invalidate({ vmid: vm.vmid, node: vm.node }) }
      ids.forEach(close)
      setConflictKeys(null)
      onStale?.(null)
      setSaved(label)
      panel?.setDirty(false)
    } catch (err) {
      if (err?.code === 'conflict') {
        setConflict({ base: config })
        invalidate({ vmid: vm.vmid, node: vm.node })
      }
      throw err
    }
  }

  const saveRow = async (id, label) => {
    const r = resultOf(id)
    if (!r || r.errors.length || !hasChanges(r) || kit.wait) return
    const typed = kit.typed(config, r)
    const go = (confirmName) => send(kit.body(r, config.digest, confirmName), label, [id])
    if (typed) {
      openConfirm({ summary: <><p className="font-semibold">{typed}.</p><ul className="list-disc pl-5">{kit.describe(r).map((l) => <li key={l}>{l}</li>)}</ul></>, confirmName: vm.name, label: 'Save', edits: true, run: () => go(vm.name) })
      return
    }
    setBusy(id)
    setRowError((e) => ({ ...e, [id]: null }))
    try { await go() } catch (err) { setRowError((e) => ({ ...e, [id]: err })) } finally { setBusy(null) }
  }

  const reviewAll = () => {
    const merged = mergeResults(dirtyList.map(([, r]) => r))
    const typed = kit.typed(config, merged)
    openConfirm({
      danger: !!typed, confirmName: typed ? vm.name : null, label: `Save ${dirtyList.length} changes`, edits: true,
      summary: (
        <div className="space-y-2" data-testid="review-list">
          <p className="font-semibold">Review {dirtyList.length} changes to {vm.name}</p>
          {typed && <p className="font-semibold">{typed}.</p>}
          {dirtyList.map(([id, r]) => (
            <div key={id}><p className="font-medium">{labelOf(id, rows, kit)}</p><ul className="list-disc pl-5">{kit.describe(r).map((l) => <li key={l}>{l}</li>)}</ul></div>
          ))}
          {merged.warnings.length > 0 && <ul className="text-amber-800 dark:text-amber-300">{merged.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
          {vm.status === 'running' && <p className={muted}>Changes that cannot be applied while it runs wait for the next restart (shown as pending).</p>}
        </div>
      ),
      run: () => send(kit.body(merged, config.digest, typed ? vm.name : undefined), `${dirtyList.length} ${kit.change}s`, dirtyList.map(([id]) => id)),
    })
  }

  const pendingKeys = Object.keys(pending ?? {})
  const revertable = pendingKeys.filter((k) => !kit.revertReason([k]))
  const foreign = pendingKeys.filter((k) => !revertable.includes(k))
  const revert = async (keys, what) => {
    const out = await kit.ops.revert(vm.node, vm.vmid, keys, config.digest)
    if (out?.upid) await run(Promise.resolve(out), { label: `Revert ${what} on ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
    else { toast({ tone: 'ok', title: `Reverted ${what}` }); invalidate({ vmid: vm.vmid, node: vm.node }) }
  }

  const regenDialog = () => openConfirm({
    danger: false, label: 'Regenerate', testid: 'ci-regenerate-form',
    summary: <p>Rebuilds the cloud-init drive of {vm.name} from the current settings. A running guest reads it at its next boot.</p>,
    run: async () => { await ops.regenerateCloudinit(vm.node, vm.vmid); toast({ tone: 'ok', title: `Cloud-init drive of ${vm.name} regenerated` }); invalidate({ vmid: vm.vmid, node: vm.node }) },
  })

  const removeDialog = (row, kind) => {
    const k = row.key
    if (kind === 'destroy') {
      openConfirm({
        confirmName: vm.name, label: kit.destroyLabel,
        summary: <><p className="font-semibold">{String(config[k])} is deleted from the storage.</p><p>Its data is gone; this cannot be undone.</p></>,
        run: async () => { await kit.ops.destroy(vm.node, vm.vmid, k, { confirm: vm.name, digest: config.digest }); toast({ tone: 'ok', title: kit.destroyed(k, vm.name) }); invalidate({ vmid: vm.vmid, node: vm.node }) },
      })
      return
    }
    if (kind === 'detach') {
      const d = kit.detach(vm, config, k)
      openConfirm({
        confirmName: d.typed ? vm.name : null, label: 'Detach', danger: d.danger, summary: d.summary,
        run: async () => {
          const out = await kit.ops.detach(vm.node, vm.vmid, k, { digest: config.digest, ...(d.typed ? { confirm: vm.name } : {}) })
          if (out?.upid) await run(Promise.resolve(out), { label: `Detach ${k} from ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid })
          else { toast(kit.detached(k, out)); invalidate({ vmid: vm.vmid, node: vm.node }) }
        },
      })
      return
    }
    const r = { changes: {}, delete: [k], add_disks: [], errors: [], warnings: [] }
    const typed = kit.typed(config, r)
    openConfirm({
      confirmName: typed ? vm.name : null, label: 'Remove', danger: true,
      summary: <><p className="font-semibold">{typed ? `${typed}.` : `${k} (${String(config[k]).split(',')[0]}) is removed from ${vm.name}.`}</p>{row.kind === 'special' && <p>The volume is kept as an unused disk.</p>}</>,
      run: () => send(kit.body(r, config.digest, typed ? vm.name : undefined), `Remove ${k} from ${vm.name}`, []),
    })
  }

  function startAction(row, kind) {
    started.current = true
    setSaved(null)
    onStale?.(null)
    if (kind === 'edit') return openRow(row.id)
    if (kind === 'remove' || kind === 'destroy' || kind === 'detach') return removeDialog(row, kind)
    if (kind === 'regen') return regenDialog()
    return setAction({ rowId: row.id, kind })
  }

  // ---- what the panel shows -------------------------------------------------------------------------------------
  const scoped = scope.review
    ? rows.filter((r) => edits[r.id])  // review M4: every row edited and kept, whatever its group
    : rowsInScope(rows, scope).filter((r) => !scope.pendingOnly || pendingOf(r, pending ?? {}).length > 0)
  const openIds = Object.keys(edits)
  const single = openIds.length === 1 && dirtyList.length < 2 ? openIds[0] : null

  // A confirmation (typed name where it applies) replaces the panel's content until it is done or cancelled.
  if (confirm) {
    return (
      <ConfirmForm summary={confirm.summary} confirmName={confirm.confirmName ?? null} confirmLabel={confirm.label} danger={confirm.danger ?? true}
        testid={confirm.testid ?? 'hw-confirm'} onConfirm={confirm.run} onClose={() => setConfirm(null)} />
    )
  }

  const editor = (id, label, m, r) => {
    const Form = m.Form
    const own = id === single
    const wait = r && !r.errors.length && hasChanges(r) ? kit.wait ?? null : null
    const buttons = (
      <>
        <button type="button" className={btnNeutral} onClick={() => (panel ? panel.requestClose() : close(id))} data-testid="hw-cancel">Cancel</button>
        {/* UI-03: Save says why it cannot run yet; a click goes to the first problem */}
        <SubmitButton form={`hw-form-${id}`} className={`${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`} disabled={busy === id} busy={busy === id} testid="hw-save"
          reason={busy === id ? null : !r ? 'Loading…' : r.errors.length > 0 ? `Fix ${r.errors.length === 1 ? 'the problem' : `the ${r.errors.length} problems`} above first.` : !hasChanges(r) ? 'Nothing changed yet.' : wait}
          reasonTone={r?.errors.length ? 'danger' : 'muted'} onBlocked={() => { if (wait) return; const f = document.getElementById(`hw-form-${id}`); focusFirstProblem({ root: f, fallback: f?.querySelector(r?.errors.length ? '[data-testid=hw-notes]' : 'input:not([type=hidden]), select, textarea') }) }}>
          {busy === id ? 'Saving…' : 'Save'}
        </SubmitButton>
      </>
    )
    return (
      <form id={`hw-form-${id}`} className={`space-y-3 ${own ? 'pt-1' : 'mt-2 rounded-lg bg-slate-50 p-3 ring-1 ring-slate-200 dark:bg-well/60 dark:ring-white/10'}`} data-testid={`hw-form-${id}`}
        onSubmit={(e) => { e.preventDefault(); saveRow(id, label) }}>
        <Form value={valueOf(id)} onChange={(v) => setEdits((x) => ({ ...x, [id]: v }))} choices={choices} ctx={{ ...ctx, nodeName: vm.node }} />
        <Notes result={r} />
        {vm.status === 'running' && r && hasChanges(r) && <p className={`text-xs ${muted}`}>{kit.running}</p>}
        {rowError[id] && <p role="alert" data-testid="hw-error" className="text-sm text-rose-800 dark:text-rose-300">{String(rowError[id].message ?? rowError[id])}</p>}
        {own ? <SlotFooter>{buttons}</SlotFooter> : <div className="flex justify-end gap-2">{buttons}</div>}
      </form>
    )
  }

  const actionForm = (row) => {
    const done = () => setAction(null)
    const p = parseProps(config[row.key], 'file')
    const storage = p.file?.split(':')[0]
    if (kit.actionForm?.[action.kind]) {
      // called, not used as a component: the kit is made anew with each answer, and the form must keep what was typed
      return kit.actionForm[action.kind]({ vm, row, digest: config.digest, onDone: (label) => { done(); if (label) setSaved(label) }, onConflict: (err) => { stale(err); done() }, panel: scope.rows?.length === 1 && openIds.length === 0 })
    }
    const alone = scope.rows?.length === 1 && openIds.length === 0
    if (action.kind === 'resize') return <ResizeLine key="resize" kit={kit} vm={vm} disk={row.key} size={p.size} storage={(choices.imageStorages ?? []).find((s) => s.storage === storage)} digest={config.digest} run={run} onDone={done} panel={alone} />
    if (action.kind === 'move') return <MoveLine key="move" kit={kit} vm={vm} disk={row.key} from={storage} storages={choices.imageStorages} digest={config.digest} run={run} onDone={done} panel={alone} />
    return null
  }

  // said once, in the pending bar: the Revert buttons point there
  const waitAt = kit.wait && !reason && gate.allowed ? 'hw-wait' : null
  const rowView = (row) => {
    const m = kit.modelOf(row, config, vm.node)
    const open = !!edits[row.id]
    const r = open ? resultOf(row.id) : null
    const pkeys = pendingOf(row, pending ?? {})
    const back = pkeys.filter((k) => revertable.includes(k))
    const isDirty = !!r && hasChanges(r)
    const acts = kit.actions(row)
    const whyNot = (kind) => reason ?? (gate.allowed ? kit.actionReason(row, kind) ?? (waits(kind) ? kit.wait : null) : gate.reason)
    const menu = [
      ...(m && !open ? [{ id: 'edit', label: 'Edit…', testid: 'row-edit', reason: whyNot('edit'), onSelect: () => openRow(row.id) }] : []),
      ...acts.map(([kind, label, testid, danger]) => ({ id: kind, label, testid, danger, reason: whyNot(kind), onSelect: () => startAction(row, kind) })),
    ]
    const alone = scoped.length === 1 && open
    return (
      <li key={row.id} className="py-2.5" data-testid={`hw-row-${row.id}`} data-dirty={isDirty || undefined} data-pending={pkeys.length > 0 || undefined}>
        <div className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
              {isDirty && <span aria-label="edited, not saved" title="Edited, not saved" data-testid="dirty-dot" className="h-2 w-2 rounded-full bg-cobalt dark:bg-cobalt-soft" />}
              {row.label}
              {pkeys.length > 0 && <PendingChip />}
            </p>
            <p className={`${kit.wrap} text-sm ${muted}`} data-testid="hw-summary">{row.summary}</p>
            {pkeys.length > 0 && <PendingLines keys={pkeys} pending={pending} wrap={kit.wrap} />}
          </div>
          {pkeys.length > 0 && (
            <GatedButton className={`${btnNeutral} px-2 py-1`} reason={reason ?? kit.wait ?? kit.revertReason(pkeys)} reasonAt={waitAt} label={`Revert pending ${row.label}`} testid="row-revert" onClick={() => openConfirm({ danger: false, label: 'Revert', summary: <p>Drops the pending change{back.length > 1 ? 's' : ''} to {back.join(', ')} on {vm.name}; the running values stay.</p>, run: () => revert(back, back.join(', ')) })}>
              <RotateCcw aria-hidden="true" className="h-4 w-4" />Revert
            </GatedButton>
          )}
          {menu.length > 0 && !(alone && menu.length === 1) && (
            <Menu label={`${row.label}: actions`} iconOnly entries={menu} align="right" width="w-48" testid="row-menu" />
          )}
          {menu.length === 0 && m == null && !row.raw && acts.length === 0 && <MoreHorizontal aria-hidden="true" className="h-4 w-4 opacity-0" />}
        </div>
        {(row.kind === 'hostpci' || row.kind === 'usb') && row.raw && <div className="mt-2"><RawDevice k={row.key} host={parseProps(config[row.key], 'host').host} /></div>}
        {action?.rowId === row.id && actionForm(row)}
        {open && m && editor(row.id, row.label, m, r)}
      </li>
    )
  }

  const adderId = scope.adder ? `add:${scope.adder}` : null
  const adder = adderId ? kit.adders[scope.adder] : null
  const restart = action?.kind === 'restart'
  const pendingBar = scope.pendingOnly || (pendingKeys.length > 0 && scoped.some((r) => pendingOf(r, pending ?? {}).length > 0))
  const badRows = dirtyList.filter(([, r]) => r.errors.length > 0)
  const footerBusy = !!single || dirtyList.length >= 2 || (action && scope.rows?.length === 1) || restart || (adderId && edits[adderId])

  return (
    <div className="space-y-4" data-testid="vm-hardware">
      {template && kit.word === 'VM' && <p className="text-sm" data-testid="template-note">This is a template: its hardware is read-only (only name, notes, tags and protection change, in Options). Proxmox cannot turn a template back into a VM; use <span className="font-medium">Deploy from template</span> to make a VM from it.</p>}

      {conflictKeys && (
        <div role="alert" data-testid="hw-conflict" className="rounded-lg bg-amber-50 p-3 text-sm text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
          The configuration changed while you were editing{conflictKeys.length ? <>: <span className="font-mono">{conflictKeys.join(', ')}</span></> : ''}. Nothing was saved. The values shown are current; your open edits are kept: check them and save again.
        </div>
      )}

      {saved && !conflictKeys && (
        <p role="status" data-testid="hw-saved" className="rounded-lg bg-emerald-50 px-3 py-2 text-sm text-emerald-900 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-100 dark:ring-emerald-400/30">
          Saved: {saved}.{pendingKeys.length > 0 ? ` What cannot change while the ${kit.word} runs is pending until the next restart (below, and in the header).` : ''}
        </p>
      )}

      {startWaits && !started.current && waitAt && !pendingBar && <p className={`text-sm ${muted}`} data-testid="hw-wait">{kit.wait}</p>}

      {pendingBar && (
        <div data-testid="pending-bar" className="space-y-2 rounded-lg bg-amber-50 px-3 py-2 text-sm ring-1 ring-amber-300 dark:bg-amber-500/10 dark:ring-amber-400/30">
          <p><span className="font-semibold">{pendingKeys.length ? `${pendingKeys.length} change${pendingKeys.length > 1 ? 's' : ''} pending` : 'Nothing pending'}</span>{' '}
            <span className={muted}>{!pendingKeys.length ? '' : vm.status === 'running' ? kit.restartNote : `They apply when the ${kit.word} starts.`}</span></p>
          {waitAt && <p id={waitAt} className={muted} data-testid="hw-wait">{kit.wait}</p>}
          {pendingKeys.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {vm.status === 'running' && <GatedButton className={btnPrimary} reason={reason} label="Restart now" testid="pending-restart" onClick={() => { started.current = true; setAction({ rowId: '__restart', kind: 'restart' }) }}>Restart now</GatedButton>}
              {/* Revert all reverts every group's pending change: only in the Pending panel (the header chip) */}
              {scope.pendingOnly && <GatedButton className={btnNeutral} reason={reason ?? kit.wait ?? (revertable.length ? null : kit.revertReason(pendingKeys))} reasonAt={waitAt} label="Revert all pending changes" testid="pending-revert-all" onClick={() => openConfirm({ danger: false, label: 'Revert all', summary: <><p>Drops the pending changes to {revertable.join(', ')} on {vm.name}. The running values stay.</p>{foreign.length > 0 && <p>{foreign.join(', ')}: {kit.revertReason(foreign)}.</p>}</>, run: () => revert(revertable, 'all pending changes') })}>
                <RotateCcw aria-hidden="true" className="h-4 w-4" />Revert all
              </GatedButton>}
            </div>
          )}
          {restart && (
            <InlineConfirm panel question={`Restart ${vm.name} now?`} effect={kit.restartEffect} confirmLabel="Reboot" onCancel={() => setAction(null)} testid="restart-confirm"
              onConfirm={async () => { await run(kit.ops.power(vm.node, vm.vmid, { action: 'reboot' }), { label: `Reboot ${vm.name}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid }); setAction(null) }} />
          )}
        </div>
      )}

      {adder && (
        <div data-testid={`hw-row-${adderId}`}>
          {!writable ? <p className={`text-sm ${muted}`}>{reason ?? gate.reason}</p>
            : edits[adderId] ? editor(adderId, adder.label, { Form: adder.Form }, resultOf(adderId))
              : saved ? <button type="button" className={btnNeutral} onClick={() => openRow(adderId)} data-testid={`hw-add-${scope.adder}`}><Plus aria-hidden="true" className="h-4 w-4" />{adder.label.replace(/^Add/, 'Add another')}</button>
                : <p className={muted}>Loading…</p>}
        </div>
      )}

      {scoped.length > 0 && (
        <ul className="divide-y divide-slate-200 dark:divide-white/[0.08]" data-testid={scope.groups ? `hw-group-${scope.groups.join('-')}` : 'hw-rows'}>
          {scoped.map(rowView)}
        </ul>
      )}
      {!adder && scoped.length === 0 && (
        <p className={`text-sm ${muted}`} data-testid="hw-empty">{scope.pendingOnly ? `No changes are pending: the running ${kit.word} matches its configuration.` : scope.review ? (kit.word === 'VM' ? 'No unsaved hardware edits.' : 'No unsaved edits.') : scope.rows ? 'This device is gone (removed or renamed).' : 'None.'}</p>
      )}

      {links.length > 0 && writable && (
        <div className="flex flex-wrap gap-2 border-t border-slate-200 pt-3 dark:border-white/[0.08]">
          {links.map(([panelId, label]) => (
            <button key={panelId} type="button" className={`${btnNeutral} px-2 py-1 text-xs`} onClick={() => onLink?.(panelId)} data-testid={`hw-link-${panelId}`}><Plus aria-hidden="true" className="h-3.5 w-3.5" />{label}</button>
          ))}
        </div>
      )}

      {dirtyList.length >= 2 && (
        <SlotFooter>
          <div className="flex w-full flex-wrap items-center gap-2" data-testid="review-bar">
            <span className="mr-auto text-sm"><span className="font-semibold">{dirtyList.length} rows edited</span> <span className={muted}>{dirtyList.map(([id]) => labelOf(id, rows, kit)).join(', ')}</span></span>
            <button type="button" className={btnNeutral} onClick={() => dirtyList.forEach(([id]) => close(id))}>Discard all</button>
            <SubmitButton type="button" inline className={btnPrimary} onClick={reviewAll} testid="review-open" reasonTone={badRows.length ? 'danger' : 'muted'}
              reason={badRows.length ? `Fix ${badRows.map(([id]) => labelOf(id, rows, kit)).join(', ')} first.` : kit.wait ?? null}
              onBlocked={() => { const [bad] = badRows; if (!bad) return; const f = document.getElementById(`hw-form-${bad[0]}`); focusFirstProblem({ root: f, fallback: f?.querySelector('input:not([type=hidden]), select, textarea') }) }}>
              Review {dirtyList.length} changes
            </SubmitButton>
          </div>
        </SlotFooter>
      )}
      {!footerBusy && panel && (
        <SlotFooter><button type="button" className={btnNeutral} onClick={panel.close} data-testid="panel-done">Close</button></SlotFooter>
      )}
    </div>
  )
}

function labelOf(id, rows, kit) {
  if (id.startsWith('add:')) return kit.adders[id.slice(4)].label.replace(/^Add /, 'New ')
  return rows.find((r) => r.id === id)?.label ?? id
}

/** Fill add rows' defaults (first storage, first bridge) once the lists arrive. */
function useEffectOnChoices(choices, edits, setEdits, modelFor, baseline) {
  const loaded = !!choices?.nodeName
  useEffect(() => {
    if (!loaded) return
    setEdits((e) => {
      let changed = false
      const next = { ...e }
      for (const id of Object.keys(e)) {
        if (!id.startsWith('add:')) continue
        const fresh = modelFor(id)?.from()
        const cur = e[id]
        if (fresh && (('storage' in cur && !cur.storage && fresh.storage) || ('bridge' in cur && cur.bridge === 'vmbr0' && fresh.bridge && fresh.bridge !== cur.bridge))) {
          next[id] = { ...cur, ...(fresh.storage && !cur.storage ? { storage: fresh.storage } : {}), ...(fresh.bridge ? { bridge: fresh.bridge } : {}) }
          // defaults filled in are not the person's edit: an untouched form stays untouched
          if (baseline && baseline.current[id] === JSON.stringify(cur)) baseline.current[id] = JSON.stringify(next[id])
          changed = true
        }
      }
      return changed ? next : e
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded])
}

/** Resize: grow only (Proxmox refuses to shrink), free space on the disk's storage shown. */
function ResizeLine({ kit, vm, disk: k, size, storage, digest, run, onDone, panel }) {
  const [grow, setGrow] = useState('10')
  const ok = /^\d+$/.test(grow) && Number(grow) >= 1 && Number(grow) <= 65536
  const now = sizeGiB(size)
  return (
    <div className={panel ? '' : 'mt-2'}>
      <InlineConfirm panel={panel} question={`Grow ${k}?`} confirmLabel={`Grow ${kit.disk}`} disabled={!ok} reason="Enter the GiB to add (1 to 65536) first." onCancel={onDone} testid="resize-form"
        effect={`${kit.resizeEffect}${storage && Number.isFinite(storage.avail) ? ` ${fmtGiB(storage.avail)} free on ${storage.storage}.` : ''}`}
        onConfirm={async () => { await run(kit.ops.resize(vm.node, vm.vmid, k, { grow_gb: Number(grow), digest }), { label: `Grow ${k} of ${vm.name} by ${grow} GiB`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid }); onDone() }}>
        <label className="flex items-center gap-2"><span className={muted}>Add</span>
          <input value={grow} onChange={(e) => setGrow(e.target.value)} inputMode="numeric" aria-label="GiB to add" aria-invalid={!ok || undefined} className={`w-24 font-mono tabular-nums ${input}`} data-testid="resize-gb" autoFocus />
          <span className={muted}>GiB{now != null && ok ? ` → ${Math.round((now + Number(grow)) * 10) / 10} GiB` : ''}</span>
        </label>
        {storage && ok && Number(grow) * 1024 ** 3 > storage.avail && <span className="basis-full text-xs text-amber-800 dark:text-amber-300">More than the free space on {storage.storage}.</span>}
      </InlineConfirm>
    </div>
  )
}

/** Move to another storage: a task; the source is kept as unused unless "delete source" is ticked. */
function MoveLine({ kit, vm, disk: k, from, storages, digest, run, onDone, panel }) {
  const targets = (storages ?? []).filter((s) => s.storage !== from && s.enabled !== 0 && s.active)
  const [picked, setTo] = useState('')
  const [del, setDel] = useState(false)
  // the first one until another is picked, and again when that one is not in the list any more (the disk is there now): what is shown is sent
  const to = (targets.find((s) => s.storage === picked) ?? targets[0])?.storage ?? ''
  return (
    <div className={panel ? '' : 'mt-2'}>
      <InlineConfirm panel={panel} question={`Move ${k} off ${from}?`} confirmLabel={`Move ${kit.disk}`} disabled={!to || !!kit.moveProblem?.(del)} reason={kit.moveProblem?.(del) ?? (storages ? 'No other storage to move it to.' : storages === null ? STORAGES_UNREAD : 'Loading the storages…')} onCancel={onDone} testid="move-form"
        effect={kit.moveEffect}
        onConfirm={async () => { await run(kit.ops.move(vm.node, vm.vmid, k, { storage: to, delete_source: del, digest }), { label: `Move ${k} of ${vm.name} to ${to}`, target: `${vm.name} on ${vm.node}`, vmid: vm.vmid }); onDone() }}>
        <label className="flex items-center gap-2"><span className={muted}>To</span>
          <select value={to} onChange={(e) => setTo(e.target.value)} aria-label="Target storage" className={input} data-testid="move-storage">
            {!targets.length && <option value="">{storages ? 'No other storage' : storages === null ? 'Could not be read' : 'Loading…'}</option>}
            {targets.map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({fmtGiB(s.avail)} free)</option>)}
          </select>
        </label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={del} onChange={(e) => setDel(e.target.checked)} className="h-4 w-4" />Delete the source after the copy</label>
      </InlineConfirm>
    </div>
  )
}

export { GROUPS }
