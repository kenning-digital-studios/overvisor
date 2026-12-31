// SPDX-License-Identifier: AGPL-3.0-or-later
// "Needs attention" above the cards of the Clusters page: one row for each problem of any cluster, which opens the page where it can be
// fixed. Green only when every part of every cluster was read (src/lib/attention.js); what was not is named.
import { CheckCircle2, CircleHelp } from 'lucide-react'
import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { FIRST, partsText } from '../../lib/attention'
import { ALERTS_HIDDEN } from '../../lib/session'
import { formatClock, formatShort, formatTimestamp } from '../../lib/time'
import { useMediaQuery } from '../../lib/useMediaQuery'
import { Chip, Notice, mono, td } from '../fw/parts'
import { btnNeutral, card, ease, hairline, muted } from '../ui'

const LEVEL = { act: { tone: 'bad', label: 'Act' }, watch: { tone: 'warn', label: 'Watch' } }
/** `n`: how many rows have that level. */
export const LevelChip = ({ level, n = null }) => <Chip status={{ ...LEVEL[level], why: [], label: n === null ? LEVEL[level].label : `${n} ${LEVEL[level].label}` }} />

// The link lies over its whole row, so the row is one target and one stop of the Tab key.
const ROW_LINK = `font-medium after:absolute after:inset-0 after:rounded focus-visible:outline-none focus-visible:after:ring-2 focus-visible:after:ring-inset focus-visible:after:ring-cobalt dark:focus-visible:after:ring-cobalt-soft`
const What = ({ r }) => (r.to ? <Link to={r.to} className={ROW_LINK}>{r.text}</Link> : <span className="font-medium">{r.text}</span>)
const rowCls = (r) => `relative ${r.to ? `${ease} hover:bg-slate-50 dark:hover:bg-white/5` : ''}`
const wrap = '[overflow-wrap:anywhere]'

function Rows({ rows, at, id }) {
  const wide = useMediaQuery('(min-width: 768px)')
  const since = (r) => (r.since === null ? '—' : formatShort(r.since, at))
  if (!wide) {
    return (
      <ul id={id} aria-label="Needs attention" className={`divide-y divide-slate-100 overflow-hidden dark:divide-white/[0.06] ${card}`} data-testid="attention-rows">
        {rows.map((r, i) => (
          <li key={i} data-testid="attention-row" data-cluster={r.cluster} data-level={r.level} className={`px-3 py-2 text-sm ${rowCls(r)}`}>
            <span className="flex items-start gap-2"><LevelChip level={r.level} /><span className={`min-w-0 ${wrap}`}><What r={r} /></span></span>
            <span className={`mt-1 block text-xs ${wrap} ${muted}`}>{r.name} · {r.where}{r.since !== null && <> · <span className={mono}>{since(r)}</span></>}</span>
          </li>
        ))}
      </ul>
    )
  }
  return (
    <div className={`overflow-hidden ${card}`}>
      <table className="w-full text-left text-sm" data-testid="attention-rows" id={id}>
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
          <tr>{['State', 'Cluster', 'What', 'Where', 'Since'].map((h) => <th key={h} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {rows.map((r, i) => (
            <tr key={i} data-testid="attention-row" data-cluster={r.cluster} data-level={r.level} className={rowCls(r)}>
              <td className={td}><LevelChip level={r.level} /></td>
              <td className={`${td} ${wrap}`}>{r.name}</td>
              <td className={`${td} ${wrap}`}><What r={r} /></td>
              <td className={`${td} ${wrap}`}>{r.where}</td>
              <td className={`${td} whitespace-nowrap ${mono}`}>{since(r)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const asOf = (p) => (p.at === null ? p.why : `as of ${formatTimestamp(p.at)}`)

function Body({ list, error }) {
  const [all, setAll] = useState(false)
  const id = useId()
  const { rows, unknown, old, off, at, oldest } = list
  const gaps = [
    unknown.length > 0 && `not checked: ${partsText(unknown)}`,
    old.length > 0 && `old: ${partsText(old, asOf)}`,
    list.stale && !old.length && 'a part of it is old',
    list.dropped && 'the list of clusters is being read again',
    list.hidden && `${ALERTS_HIDDEN[0].toLowerCase()}${ALERTS_HIDDEN.slice(1)}`,
  ].filter(Boolean)
  const fine = list.fine && !error
  const checked = at !== null && `Checked ${formatTimestamp(at)}${oldest !== null && at - oldest >= 60 ? `, oldest part ${formatClock(oldest)}` : ''}`
  const cut = list.total > rows.length && `${rows.length} of ${list.total} listed`
  const notes = [cut, checked, ...(rows.length ? gaps : []), off.length > 0 && `Off: ${partsText(off, () => null)}`].filter(Boolean)
  return (
    <>
      {error && <Notice tone="warn" testid="attention-failed">The last refresh of this list failed ({String(error.message ?? error)}).</Notice>}
      {rows.length > 0 ? <Rows rows={all ? rows : rows.slice(0, FIRST)} at={at} id={id} /> : (
        <p data-testid="attention-none" data-fine={fine} className={`flex items-start gap-2 px-3 py-2 text-sm ${card}`}>
          {fine ? <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-300" /> : <CircleHelp aria-hidden="true" className={`mt-0.5 h-4 w-4 shrink-0 ${muted}`} />}
          <span className={`min-w-0 ${wrap}`}>{fine ? 'Nothing needs attention' : ['Nothing found', ...gaps].join('; ')}</span>
        </p>
      )}
      {rows.length > FIRST && <button type="button" className={btnNeutral} aria-expanded={all} aria-controls={id} onClick={() => setAll(!all)} data-testid="attention-all">{all ? `Show the first ${FIRST}` : `Show all ${rows.length}`}</button>}
      {notes.length > 0 && <p className={`text-xs ${wrap} ${muted}`} data-testid="attention-checked">{notes.map((n) => n[0].toUpperCase() + n.slice(1)).join(' · ')}</p>}
    </>
  )
}

/** @param {{ list: ReturnType<typeof import('../../lib/attention').attentionList>|null, loading: boolean, error: any }} props `error`: of the last read */
export default function Attention({ list, loading, error }) {
  const id = useId()
  return (
    <section aria-labelledby={id} className="space-y-2" data-testid="attention">
      <h2 id={id} className="text-lg font-semibold">Needs attention</h2>
      {list ? <Body list={list} error={error} />
        : loading ? <p role="status" className={`px-3 py-2 text-sm ${card} ${muted}`} data-testid="attention-checking">Checking…</p>
          : <Notice tone="warn" testid="attention-unread">The list could not be read{error ? `: ${String(error.message ?? error)}` : ''}. What needs attention is not known.</Notice>}
    </section>
  )
}
