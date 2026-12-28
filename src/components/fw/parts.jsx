// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the pieces the three firewall views and the node networks (NET-01) share: the status chip with its reasons, the table that scrolls by itself, the
// notices, and the list of what could not be read. Green, amber and red are states only (docs/BRAND.md).
import { useEffect, useRef } from 'react'
import { AlertTriangle, CheckCircle2, CircleHelp, CircleSlash, XCircle } from 'lucide-react'
import { groupErrors, olderText } from '../../lib/firewall'
import { Link } from '../../lib/router'
import { ease, focusRing, hairline, muted } from '../ui'

export const td = 'px-3 py-1.5 align-top'
export const mono = 'font-mono tabular-nums'
export const link = `rounded underline-offset-2 hover:underline ${focusRing}`
export const dash = <span className={muted}>—</span>

const CHIP = {
  good: [CheckCircle2, 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30'],
  warn: [AlertTriangle, 'bg-amber-50 text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30'],
  bad: [XCircle, 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30'],
  none: [CircleSlash, 'bg-slate-100 text-slate-700 ring-slate-500/30 dark:bg-white/5 dark:text-slate-300 dark:ring-slate-400/30'],
  unknown: [CircleHelp, 'bg-white text-slate-700 ring-slate-500/60 dark:bg-transparent dark:text-slate-200 dark:ring-slate-400/60'],
}

/** `wrap`: beside another value in a narrow box, where a chip on one line would lie over it. @param {{ status: import('../../lib/firewall').Status, wrap?: boolean }} p */
export function Chip({ status, wrap = false }) {
  const [Icon, cls] = CHIP[status.tone]
  return (
    <span data-testid="fw-chip" data-tone={status.tone} className={`inline-flex items-center gap-1 ${wrap ? 'max-w-full rounded-xl' : 'whitespace-nowrap rounded-full'} px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${cls}`}>
      <Icon aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />{status.label}
    </span>
  )
}

/** The chip, and under it why, in words that everybody can read without pointing at anything. */
export function Status({ status, wrap }) {
  return (
    <>
      <Chip status={status} wrap={wrap} />
      {status.why.map((w) => <span key={w} data-testid="fw-why" className="mt-0.5 block text-xs">{w}</span>)}
    </>
  )
}

/** A table that scrolls sideways by itself when the window is narrow; the keyboard can reach and scroll it. */
export function Table({ label, heads, testid, children }) {
  const box = useRef(null)
  // data-covered: columns lie under the Status column now, so its edge is drawn (STICKY)
  useEffect(() => {
    const el = box.current
    const look = () => { el.dataset.covered = String(el.scrollWidth - el.clientWidth - el.scrollLeft > 1) }
    look()
    const ro = new ResizeObserver(look)
    ro.observe(el)
    ro.observe(el.firstElementChild)
    el.addEventListener('scroll', look, { passive: true })
    return () => { ro.disconnect(); el.removeEventListener('scroll', look) }
  }, [])
  return (
    <div ref={box} role="region" aria-label={`${label} (scrolls sideways when wider than the window)`} tabIndex={0} data-scroll-region="x"
      className={`group/table relative overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08] ${focusRing}`}>
      <table className="w-full text-left text-sm" data-testid={testid}>
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
          <tr>{heads.map((h) => <th key={h} scope="col" className={`whitespace-nowrap px-3 py-2 font-medium ${h === 'Status' ? STICKY : ''}`}>{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">{children}</tbody>
      </table>
    </div>
  )
}
/** From the medium width on, the Status column stays in sight while the other columns scroll under it. While it covers some, a line and a
 * shadow at its edge show that. They are an element of their own: cells that share their borders draw neither a border here nor a box-shadow. */
export const STICKY = `bg-white dark:bg-surface md:sticky md:right-0 md:before:pointer-events-none md:before:absolute md:before:inset-y-0 md:before:-left-3 md:before:hidden md:before:w-3
  md:before:border-r md:before:border-slate-300 md:before:bg-gradient-to-l md:before:from-slate-900/20 md:before:to-transparent dark:md:before:border-slate-600 dark:md:before:from-black/50
  md:group-data-[covered=true]/table:before:block`

export function Notice({ tone = 'info', testid, role, children }) {
  const c = tone === 'warn'
    ? 'bg-amber-50 text-amber-950 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30'
    : 'bg-slate-100 text-slate-800 ring-slate-300 dark:bg-white/5 dark:text-slate-200 dark:ring-white/15'
  return <div data-testid={testid} role={role} className={`rounded-xl px-4 py-2.5 text-sm ring-1 ring-inset ${c}`}>{children}</div>
}

/** Nothing configured, or not read: the two never look the same. */
export const Empty = ({ testid = 'fw-empty', children }) => <p className={`text-sm ${muted}`} data-testid={testid}>{children}</p>
export const NotRead = ({ what, why }) => <Notice tone="warn" testid="fw-not-read">{what} could not be read{why ? `: ${why.replace(/^could not be read: /, '')}` : ''}.</Notice>

/** A row's name with its menu in front of it: in sight at every width, also while the table is scrolled to its start. */
export const WithMenu = ({ menu, children }) => (menu ? <span className="flex items-start gap-1.5"><span className="-my-1 shrink-0">{menu}</span><span className="min-w-0">{children}</span></span> : children)

export function Section({ id, title, sub, aside, children }) {
  return (
    <section aria-labelledby={id} className="space-y-2" data-testid={id}>
      <div className="flex flex-wrap items-end gap-x-3 gap-y-1">
        <div className="mr-auto"><h2 id={id} className="text-lg font-semibold">{title}</h2>{sub && <p className={`text-sm ${muted}`}>{sub}</p>}</div>
        {aside}
      </div>
      {children}
    </section>
  )
}

/** A guest's name is always a link to its Firewall tab. */
export const GuestLink = ({ vmid, name }) => <Link to={`/guests/${vmid}/firewall`} className={`font-medium ${link}`}>{name ?? `Guest ${vmid}`}</Link>
const FIRST = 10
/** The first ten, and how many more; `all`: every one, where each is a consequence. @param {{ guests: { vmid: number, name: string }[], all?: boolean }} p */
export const GuestLinks = ({ guests, all = false }) => (
  <>
    {guests.slice(0, all ? undefined : FIRST).map((g, i) => <span key={g.vmid}>{i ? ', ' : ''}<GuestLink vmid={g.vmid} name={g.name} /></span>)}
    {!all && guests.length > FIRST && ` and ${guests.length - FIRST} more`}
  </>
)
export const NodeLink = ({ node }) => <Link to={`/nodes/${node}`} className={`font-mono ${link}`}>{node}</Link>

/** What could not be read, with which part and why. @param {{ errors: any[], nameOf: (vmid: number) => string|undefined }} p */
export function Unread({ errors, nameOf }) {
  if (!errors.length) return null
  return (
    <Notice tone="warn" testid="fw-errors">
      <p className="font-medium">Some parts could not be read. What depends on them is shown as unknown.</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5">
        {groupErrors(errors).map((g) => (
          <li key={g.key} data-testid="fw-error">
            {g.part}{g.kind !== 'cluster' && ' of '}
            {g.kind !== 'cluster' && g.of.map((x, i) => <span key={x}>{i ? ', ' : ''}{g.kind === 'guest' ? <GuestLink vmid={x} name={nameOf(x)} /> : <NodeLink node={x} />}</span>)}
            : {g.why}
          </li>
        ))}
      </ul>
    </Notice>
  )
}

/** The page has older data on screen than it asked for: say so. */
export function Freshness({ q, time }) {
  const text = olderText(q, time)
  return text && <Notice tone="warn" testid={q.lastError ? 'fw-refresh-failed' : 'fw-stale'}>{text}</Notice>
}

/** A view that has no data at all: loading, or could not be read and why. */
export function NoData({ q, what, after = 'Nothing is known about it now; this does not mean that it is off.', reading = 'Reading the firewall…' }) {
  if (q.error) return <Notice tone="warn" testid="fw-failed" role="alert">{what} could not be read: {String(q.error.message ?? q.error)}. {after}</Notice>
  return <p role="status" className={muted} data-testid="fw-loading">{reading}</p>
}

/** "Not active only", a button that stays pressed. */
export function InactiveToggle({ on, onChange, count }) {
  return (
    <button type="button" aria-pressed={on} onClick={() => onChange(!on)} data-testid="fw-inactive-only"
      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-inset ${ease} ${focusRing} ${on ? 'bg-cobalt text-white ring-cobalt' : 'bg-white text-slate-800 ring-slate-300 hover:bg-slate-50 dark:bg-raised dark:text-slate-100 dark:ring-white/10 dark:hover:bg-slate-600'}`}>
      Not active only <span className={mono}>({count})</span>
    </button>
  )
}
