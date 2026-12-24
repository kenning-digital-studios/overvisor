// SPDX-License-Identifier: AGPL-3.0-or-later
// A template to deploy from: OS icon, disk size, cloud-init badge, when it was made.
import { formatBytes } from '../../lib/format'
import { formatTimestamp } from '../../lib/time'
import OsIcon from '../OsIcon'
import { focusRing, muted } from '../ui'

export default function TemplateCard({ t, selected, onSelect }) {
  return (
    <button type="button" onClick={() => onSelect(t)} aria-pressed={selected} data-testid="template-card" data-vmid={t.vmid}
      className={`flex w-full items-start gap-3 rounded-xl p-4 text-left ring-1 ring-inset ${focusRing} ${selected
        ? 'bg-cobalt-tint ring-2 ring-cobalt dark:bg-cobalt-soft/10 dark:ring-cobalt-soft'
        : 'bg-white ring-slate-200 hover:bg-slate-50 dark:bg-surface dark:ring-white/10 dark:hover:bg-white/[0.04]'}`}>
      <OsIcon os={t.os} className="mt-0.5 h-8 w-8 shrink-0" />
      <span className="min-w-0 flex-1 space-y-1">
        <span className="block truncate font-semibold">{t.name}</span>
        <span className={`block text-xs ${muted}`}>Template <span className="font-mono">{t.vmid}</span> on <span className="font-mono">{t.node}</span></span>
        <span className="flex flex-wrap gap-1.5 text-xs">
          <span className="rounded-full bg-slate-100 px-2 py-0.5 dark:bg-white/5">{formatBytes(t.disk_size)} disk</span>
          <span className="rounded-full bg-slate-100 px-2 py-0.5 dark:bg-white/5">{t.cores} cores · {(t.memory / 1024).toFixed(t.memory % 1024 ? 1 : 0)} GiB</span>
          {t.cloudinit
            ? <span className="rounded-full bg-emerald-50 px-2 py-0.5 font-medium text-emerald-800 ring-1 ring-inset ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30" data-testid="ci-badge">cloud-init</span>
            : <span className={`rounded-full px-2 py-0.5 ring-1 ring-inset ring-slate-300 dark:ring-white/15 ${muted}`}>no cloud-init</span>}
          {t.unreadable && <span className="rounded-full bg-amber-50 px-2 py-0.5 text-amber-900 dark:bg-amber-500/10 dark:text-amber-200">config not readable</span>}
        </span>
        {/* Proxmox keeps no "last changed" time for a config; the creation time is in its meta property. */}
        <span className={`block text-xs ${muted}`}>{t.created ? `Created ${formatTimestamp(t.created)}` : 'Creation time not recorded'}</span>
      </span>
    </button>
  )
}
