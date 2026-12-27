// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01: what the VM page's frame says about a container and about no VM: the header's chips and reasons, the facts on
// the Overview, the Resources tab. The facts are the API's `ct` block and config (lib/ct.js).
import { HardDrive } from 'lucide-react'
import { formatBytes } from '../../lib/format'
import { ctChips, ctRows, osLabel } from '../../lib/ct'
import { ctEditRowId } from '../../lib/ctEdit'
import { pendingOf } from '../../lib/hw'
import { DeviceTable } from '../HardwareTable'
import { Chip } from '../NodeGuests'
import { Loading, UsageBar, card, muted } from '../ui'

const COULD_NOT = "The container's configuration could not be read"

export const CtChips = ({ ct, template }) => ctChips(ct, template).map((c) => <Chip key={c.id} testid={`ct-chip-${c.id}`}>{c.label}</Chip>)

/** Under the header: every reason why the container is not managed, in the API's words. Not in the header, which stays on screen. */
export function CtBlocks({ ct }) {
  if (!ct || ct.managed) return null
  return (
    <section aria-label="Not managed" className={`px-4 py-2.5 text-sm ${card}`} data-testid="ct-blocks">
      <h2 className="font-semibold">Overvisor does not manage this container:</h2>
      <ul className={`list-disc pl-5 ${muted}`}>{ct.blocks.map((b, i) => <li key={i} className="break-words" data-code={b.code}>{b.text}</li>)}</ul>
    </section>
  )
}

export function CtUnreadable({ why }) {
  return <p role="alert" className="text-sm font-medium" data-testid="ct-unreadable">{COULD_NOT}{why ? `: ${why}` : ''}.</p>
}

/** The root disk: used of size while it runs (Proxmox reports no use of a stopped container's disk). */
export function CtRootDisk({ ct, running, disk, maxdisk }) {
  const root = ct?.volumes.find((v) => v.key === 'rootfs')
  const size = maxdisk || root?.size
  return (
    <div className="col-span-2 min-w-0 sm:col-span-4 xl:col-span-2" data-testid="fact-root-disk">
      <dt className={`text-[11px] font-medium uppercase tracking-wide ${muted}`}>Root disk</dt>
      <dd className="mt-0.5 text-sm">
        {running && size && disk != null ? <UsageBar fraction={disk / size} used={disk} total={size} label="Root disk" /> : null}
        <span className={running && size ? `block text-xs ${muted}` : 'block'}>{running && size ? `${formatBytes(disk)} of ${formatBytes(size)}` : formatBytes(size)}</span>
        {root && <span className={`block truncate text-xs ${muted}`} title={root.storage ?? root.volume}><HardDrive aria-hidden="true" className="mr-1 inline h-3 w-3 opacity-60" />{root.storage ?? root.volume}</span>}
      </dd>
    </div>
  )
}

/** The Overview's facts that only a container has. `Fact` is the page's own. */
export function CtFacts({ Fact, state, config, running, swap, maxswap }) {
  const of = (value) => (state === 'ok' ? value : <span className={muted}>{state === 'loading' ? 'Loading…' : 'Could not be read'}</span>)
  return (
    <>
      <Fact label="Swap" testid="fact-swap">{maxswap == null ? of('Not set') : maxswap === 0 ? 'None' : running ? `${formatBytes(swap)} of ${formatBytes(maxswap)}` : formatBytes(maxswap)}</Fact>
      <Fact label="OS type" testid="fact-os">{of(osLabel(config?.ostype))}</Fact>
      <Fact label="Architecture" testid="fact-arch">{of(config?.arch ?? 'amd64')}</Fact>
      <Fact label="Start at boot" testid="fact-onboot">{of(Number(config?.onboot) ? 'Yes' : 'No')}{config?.startup ? <span className={`block font-mono text-xs ${muted}`}>{config.startup}</span> : null}</Fact>
      <Fact label="Protection" testid="fact-protection">{of(Number(config?.protection) ? 'On' : 'Off')}</Fact>
    </>
  )
}

const OPTION_ROWS = ['startup', 'description', 'hostname', 'tags', 'onboot', 'protection']
/**
 * The Resources tab: the table VMs have under Hardware, with the same ⋯ menus.
 * @param {{ detail: any, status: any, pending: Record<string, any>, pendingError: any, edit: null|{ kit: any, why: (row: any, kind: string) => string|null, open: (row: any, kind: string) => void, add: React.ReactNode } }} props
 *   `edit`: null for a container that Overvisor does not manage; a `row` of null stands for the options
 */
export function CtResources({ detail, status, pending, pendingError, edit = null }) {
  if (detail.state === 'loading') return <Loading />
  if (detail.state === 'unreadable') return <p className={`text-sm ${muted}`} data-testid="resources-unreadable">{COULD_NOT}.</p>
  const { config, ct } = detail.data
  const rows = ctRows({ config, ct, status, pending })
  const n = Object.keys(pending).length
  const editRows = edit?.kit.rowsOf() ?? []
  const entries = (id) => {
    const row = editRows.find((r) => r.id === ctEditRowId(id))
    if (!edit || (!row && !OPTION_ROWS.includes(id))) return []
    if (OPTION_ROWS.includes(id)) return [{ id: 'edit', label: 'Edit…', testid: 'row-edit', reason: edit.why(null, 'edit'), onSelect: () => edit.open(null, 'edit') }]
    return [...(edit.kit.modelOf(row) ? [['edit', 'Edit…', 'row-edit']] : []), ...edit.kit.actions(row)]
      .map(([kind, label, testid, danger]) => ({ id: kind, label, testid, danger, reason: edit.why(row, kind), onSelect: () => edit.open(row, kind) }))
  }
  return (
    <section aria-label="Resources" className="space-y-2" data-testid="resources-tab">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="mr-auto text-sm font-semibold">{rows.length} resources and settings{n ? <span className="ml-2 font-normal text-amber-800 dark:text-amber-300">· {n} pending</span> : null}</h2>
        {edit?.add}
      </div>
      {pendingError && <p role="alert" className="text-sm" data-testid="pending-unreadable">The pending changes could not be read: {String(pendingError.message ?? pendingError)}.</p>}
      <DeviceTable actions={!!edit} stack testid="ct-table" pending={pending} rows={rows.map((r) => {
        const changed = pendingOf(r, pending)
        return { ...r, label: `${r.type} (${r.key})`, entries: entries(r.id), pending: changed, status: changed.length ? ['pending'] : [] }
      })} />
    </section>
  )
}
