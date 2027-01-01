// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: the VM page's Hardware tab. One compact table of every device (key, type, summary, status: pending / raw /
// mapped); each row's ⋯ menu (Edit, Resize, Move, Detach, Remove: whatever applies) opens the same side panel as
// Edit Settings. Raw hostpci/usb rows and render1's `args:` line are read-only, with the root@pam note and no actions.
import { Plus } from 'lucide-react'
import { useMemo } from 'react'
import { hardwareRows, pendingOf } from '../lib/hw'
import { hostBindings } from '../lib/vm'
import { rowStatus } from '../lib/vmMenus'
import { useWriteGate } from './Gated'
import Menu from './Menu'
import { rowActionList } from './VmHardware'
import { muted } from './ui'

const TYPE = {
  processor: 'CPU', memory: 'Memory', disk: 'Disk', unused: 'Unused disk', net: 'Network', boot: 'Boot', firmware: 'Firmware',
  hostpci: 'PCI', usb: 'USB', devices: 'Hotplug', display: 'Display', agent: 'Agent', cloudinit: 'Cloud-Init', args: 'QEMU args',
}
const typeOf = (row) => (row.kind === 'cdrom' ? (row.cloudinit ? 'Cloud-Init drive' : 'CD/DVD') : row.kind === 'special' ? (row.key === 'efidisk0' ? 'EFI disk' : 'TPM') : TYPE[row.kind] ?? row.kind)
const keyOf = (row) => row.key ?? { processor: 'cores, cpu', memory: 'memory', boot: 'boot', firmware: 'bios, machine', devices: 'hotplug, tablet', display: 'vga, serial', agent: 'agent', cloudinit: 'ci…, ipconfig' }[row.kind] ?? row.id

const STATUS_CLS = {
  pending: 'bg-amber-100 text-amber-900 ring-amber-600/30 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30',
  raw: 'bg-rose-50 text-rose-800 ring-rose-600/25 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  mapped: 'bg-cobalt-tint text-cobalt-deep ring-cobalt/25 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/30',
}

/** Every row of the table: VM-01's hardware rows, plus a read-only row for a raw `args:` line. */
/** Can a row be edited from its ⋯ menu? (Raw devices, the cloud-init drive, unused disks, specials and args: no.) */
export const rowEditable = (row) => !row.raw && !(row.kind === 'cdrom' && row.cloudinit) && !['unused', 'special', 'args'].includes(row.kind)

/** The row panels a row offers (review L2: a deep link may open only these): 'edit', 'resize', 'detach', … */
export const rowPanelKinds = (row) => (row.raw ? [] : [...(rowEditable(row) ? ['edit'] : []), ...rowActionList(row).map(([k]) => k)])

export function tableRows(config) {
  const rows = hardwareRows(config)
  if (config.args) {
    const devs = hostBindings(config).filter((b) => b.kind === 'args').map((b) => b.detail).join(', ')
    rows.push({ id: 'args', kind: 'args', key: 'args', label: 'QEMU arguments', keys: ['args'], raw: true, summary: devs ? `raw devices ${devs}` : String(config.args).slice(0, 120) })
  }
  return rows
}

/** "searchdomain: acme.example → lab.acme.example; nameserver: … → removed" */
export const pendingLines = (keys, pending) => keys.map((k) => `${k}: ${pending[k].delete ? 'removed' : pending[k].secret ? 'changed' : `${pending[k].value ?? 'unset'} → ${pending[k].pending}`}`).join('; ')

/**
 * The table of a VM's devices and of a container's resources (LXC-01).
 * @param {{ rows: Array<{ id: string, key: string, type: string, summary: string, label?: string, raw?: boolean, prose?: boolean, note?: React.ReactNode,
 *   pending?: string[], status?: string[], entries?: any[] }>, pending: Record<string, any>, actions?: boolean, stack?: boolean, testid?: string }} props
 *   a row's `pending`: its keys that have a pending change; `actions`: false leaves the column out; `stack`: on a narrow screen the type
 *   is above the key, so that the summary has the room
 */
export function DeviceTable({ rows, pending, actions = true, stack = !actions, testid = 'hw-table' }) {
  return (
    <div className="overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08]" data-scroll-region="x"
      {...(actions ? {} : { role: 'region', 'aria-label': 'Table (scrolls sideways when wider than the window)', tabIndex: 0 }) /* nothing in it takes the focus: the keyboard scrolls the region */}>
      <table className="w-full text-left text-sm" data-testid={testid}>
        <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}>
          <tr><th className="px-3 py-1.5 font-medium">Key</th><th className={`px-2 py-1.5 font-medium ${stack ? 'max-sm:hidden' : ''}`}>Type</th><th className="px-2 py-1.5 font-medium">Summary</th><th className={`px-2 py-1.5 font-medium ${stack ? 'max-sm:px-1' : ''}`}>Status</th>{actions && <th className={`w-10 px-2 py-1.5 ${stack ? 'max-sm:w-px max-sm:px-0' : ''}`}><span className="sr-only">Actions</span></th>}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {rows.map((row) => (
            <tr key={row.id} data-testid={`hw-row-${row.id}`} data-raw={row.raw || undefined} data-pending={row.pending?.length > 0 || undefined} className="align-top">
              <td data-type={stack ? row.type : undefined}
                className={`whitespace-nowrap px-3 py-1.5 font-mono text-xs leading-5 ${stack ? 'max-sm:w-px max-sm:pr-1 max-sm:whitespace-normal max-sm:before:block max-sm:before:font-sans max-sm:before:text-sm max-sm:before:content-[attr(data-type)]' : ''}`}>{row.key}</td>
              <td className={`whitespace-nowrap px-2 py-1.5 ${stack ? 'max-sm:hidden' : ''}`}>{row.type}</td>
              <td className={`${stack ? 'min-w-[10rem] sm:min-w-[14rem]' : 'min-w-[14rem]'} px-2 py-1.5`}>
                <span className={row.prose ? 'whitespace-pre-line break-words' : stack ? 'break-all max-sm:break-normal max-sm:[overflow-wrap:anywhere]' : 'break-all'} data-testid="hw-summary">{row.summary}</span>
                {row.pending?.length > 0 && <span className="block text-xs text-amber-800 dark:text-amber-300" data-testid="pending-lines">{pendingLines(row.pending, pending)}</span>}
                {row.note}
              </td>
              <td className={`whitespace-nowrap px-2 py-1.5 ${stack ? 'max-sm:px-1' : ''}`}>
                {row.status?.map((s) => <span key={s} data-status={s} className={`mr-1 inline-flex rounded-full px-1.5 text-xs font-medium ring-1 ring-inset ${STATUS_CLS[s]}`}>{s}</span>)}
              </td>
              {actions && (
                <td className={`px-2 py-1 text-right ${stack ? 'max-sm:px-0' : ''}`}>
                  {row.entries?.length > 0 ? <Menu label={`${row.label}: actions`} iconOnly entries={row.entries} align="right" width="w-44" testid="row-menu" /> : <span className="sr-only">No actions</span>}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default function HardwareTable({ vm, config, template, pending, onPanel, addMenu, lacking = () => null }) {
  const gate = useWriteGate()
  const rows = useMemo(() => (config ? tableRows(config) : []), [config])
  if (!config) return <p className={`text-sm ${muted}`}>The VM configuration could not be read.</p>
  const pendingKeys = Object.keys(pending ?? {})
  const why = (row) => (template ? 'Template: hardware is read-only' : gate.allowed ? lacking(`hw:${row.kind}`) : gate.reason)
  return (
    <section aria-label="Hardware" className="space-y-2" data-testid="hardware-tab">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">{rows.length} devices and settings{pendingKeys.length ? <span className="ml-2 font-normal text-amber-800 dark:text-amber-300">· {pendingKeys.length} pending</span> : null}</h2>
        {addMenu}
      </div>
      <DeviceTable pending={pending ?? {}} rows={rows.map((row) => ({
        id: row.id, key: keyOf(row), type: typeOf(row), summary: row.summary, label: row.label, raw: row.raw,
        pending: pendingOf(row, pending ?? {}), status: rowStatus(row, config, pendingKeys),
        entries: row.raw ? [] : [
          ...(rowEditable(row) ? [{ id: 'edit', label: 'Edit…', testid: 'row-edit', reason: why(row), onSelect: () => onPanel('hw-edit', row.id) }] : []),
          ...rowActionList(row).map(([kind, label, testid, danger]) => ({ id: kind, label, testid, danger, reason: why(row), onSelect: () => onPanel(`hw-${kind}`, row.id) })),
        ],
        note: row.raw && (
          <span className={`block text-xs ${muted}`} data-testid="hw-raw-device">
            Raw host device{row.kind === 'args' ? 's in the args line' : ''}: Only root@pam can change raw device IDs{row.kind === 'args' ? ' or args' : ''}; Overvisor leaves {row.key} unchanged.
          </span>
        ),
      }))} />
      {template
        ? <p className="text-sm" data-testid="template-note">This is a template: its hardware is read-only (only name, notes, tags and protection change, in Edit Settings → Options). Proxmox cannot turn a template back into a VM; use <span className="font-medium">Deploy from template</span> to make a VM from it.</p>
        : <p className={`text-xs ${muted}`}><Plus aria-hidden="true" className="mr-1 inline h-3 w-3" />Add hardware adds disks, network cards, drives and devices; Edit Settings has the same rows grouped.</p>}
    </section>
  )
}
