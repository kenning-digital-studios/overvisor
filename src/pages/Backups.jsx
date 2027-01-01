// SPDX-License-Identifier: AGPL-3.0-or-later
// Backups (BKP-01, BKP-03): is every guest protected? The last backup and every copy of it, the guests no job covers, the
// backup jobs (view only), the backup servers, and the backups kept of deleted guests with their copies (BKP-08), whose
// Restore is the page's only action. From GET /cluster/backups and GET /cluster/backup-copies; the page works without the
// second. What could not be read is said to be unknown; it never looks like good news.
import { AlertTriangle, CheckCircle2, CircleHelp, Loader2, RotateCcw, Search, X, XCircle } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { GatedButton, useWriteGate } from '../components/Gated'
import { UnreadBackups } from '../components/PveSignin'
import { RestoreDialog } from '../components/VmOps'
import { PageError, btnNeutral, card, ease, focusRing, hairline, input, muted } from '../components/ui'
import { IS_LIVE, getBackupCopies, getClusterBackups } from '../data'
import {
  SHOW, allCopiesRead, allDeletedRead, checkedCopies, copiesByGuest, copyChips, copyCounts, copyState, deletedRows, errorText, gcOf, guestRows, hasCopies, labelOf, lastChips, lastIsElsewhere, lastIsIn, lastRuns, nextSyncOf, noBackupServer, noticeErrors, placeLabel, runChip,
  shortJobLabel, syncName, syncsOfStore, unknowns, verifiedCount,
} from '../lib/backupCopies'
import { freshness, hasGaps, inFuture, jobLabel, notCovered, notKnown, onlyDisabled, restorable, runOf, selectionText, summarize, unknownWhy } from '../lib/backups'
import { keptBack } from '../lib/clusters'
import { currentCluster } from '../lib/cluster'
import { formatBytes, formatDuration } from '../lib/format'
import { Link, useOutletContext, useSearchParams } from '../lib/router'
import { formatDate, formatShort, formatTimestamp } from '../lib/time'
import { usePolling } from '../lib/usePolling'

const REFRESH_MS = IS_LIVE ? 60_000 : null
const TONE = {
  good: 'text-emerald-800 dark:text-emerald-300', warn: 'text-amber-800 dark:text-amber-300',
  bad: 'text-rose-700 dark:text-rose-300', none: muted,
}
const th = 'px-3 py-2 font-medium'
const td = 'px-3 py-1.5 align-top'
// docs/BRAND.md: node names, ids, times and figures in the mono font; the words next to them stay in Inter
const mono = 'font-mono tabular-nums'
const link = `rounded underline-offset-2 hover:underline ${focusRing}`

function Mark({ tone, icon: Icon, children, ...rest }) {
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap font-medium ${TONE[tone]}`} {...rest}>{Icon && <Icon aria-hidden="true" className="h-3.5 w-3.5 shrink-0" />}{children}</span>
}

const CHIP = {
  good: 'bg-emerald-50 text-emerald-800 ring-emerald-600/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30',
  warn: 'bg-amber-50 text-amber-800 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
  bad: 'bg-rose-50 text-rose-800 ring-rose-600/30 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30',
  none: 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15',
}
function Chip({ tone = 'none', children, ...rest }) {
  return <span data-tone={tone} className={`inline-flex items-center whitespace-nowrap rounded-full px-2 py-px text-xs font-medium ring-1 ring-inset ${CHIP[tone]}`} {...rest}>{children}</span>
}

/**
 * A table that scrolls sideways by itself when the window is narrow; the keyboard can reach and scroll it. `groups`: the
 * children are table bodies of their own.
 */
function Table({ label, heads, testid, groups = false, children }) {
  return (
    <div role="region" aria-label={`${label} (scrolls sideways when wider than the window)`} tabIndex={0} data-scroll-region="x" className={`relative overflow-x-auto ${card} ${focusRing}`}>
      <table className="w-full text-left text-sm" data-testid={testid}>
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}><tr>{heads.map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
        {groups ? children : <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">{children}</tbody>}
      </table>
    </div>
  )
}

function Notice({ tone = 'warn', testid, children }) {
  const c = tone === 'warn'
    ? 'bg-amber-50 text-amber-950 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30'
    : 'bg-slate-100 text-slate-800 ring-slate-300 dark:bg-white/5 dark:text-slate-200 dark:ring-white/15'
  return <div data-testid={testid} className={`rounded-xl px-4 py-2.5 text-sm ring-1 ring-inset ${c}`}>{children}</div>
}

function Section({ id, title, sub, children }) {
  return (
    <section aria-labelledby={id} className="space-y-2">
      <div><h2 id={id} className="text-lg font-semibold">{title}</h2>{sub && <p className={`text-sm ${muted}`}>{sub}</p>}</div>
      {children}
    </section>
  )
}

/** One place's figures: its title, then a number with two or three words for each. */
function Cell({ title, testid, children }) {
  return (
    <li data-testid={testid} className="min-w-0">
      <span className={`block text-xs font-medium ${muted}`}>{title}</span>
      <ul className="flex flex-wrap items-baseline gap-x-3">{children}</ul>
    </li>
  )
}
function Figure({ n, of = null, tone = 'none', small = false, testid, children }) {
  return (
    <li data-testid={testid} className="flex items-baseline gap-1 whitespace-nowrap">
      <span className={`font-semibold ${mono} ${small ? 'text-sm' : 'text-lg'} ${n && tone !== 'none' ? TONE[tone] : ''}`}>{n}</span>
      <span className="text-sm">{of != null && <>of <span className={mono}>{of}</span> </>}{children}</span>
    </li>
  )
}

const COUNTED = [['uncompared', 'none', 'not compared yet'], ['unchecked', 'none', 'not checked'], ['waiting', 'none'], ['syncing', 'none'], ['behind', 'warn'], ['missing', 'bad'], ['excluded', 'none'], ['unknown', 'none']]

function Summary({ d, c, loading }) {
  const s = summarize(d)
  const v = verifiedCount(d, c)
  const open = notKnown(d)
  const all = (n, of) => (n === of ? 'good' : 'none')
  // Late by the time that has passed only when no guest is late because of a run (the API then says which).
  const hours = d.guests.every((g) => !g.late_why)
  const noJob = s.uncovered == null || s.uncovered > 0 || s.paused > 0
  return (
    <section aria-label="Summary" className={`px-4 py-3 ${card}`} data-testid="backups-summary">
      {d.known ? null : <p className="mb-1.5 text-sm font-medium" data-testid="backups-unknown">The backups are unknown: {d.why ?? 'no backup storage could be read'}.</p>}
      <ul className="flex flex-wrap gap-x-8 gap-y-2">
        {d.known && (
          <Cell title="Guests" testid="cell-backups">
            <Figure n={s.fresh} of={s.total} tone={s.freshFailed ? 'none' : all(s.fresh, s.total)} testid="sum-fresh">backed up</Figure>
            {s.late > 0 && <Figure n={s.late} tone="warn" testid="sum-late">late{hours ? ` (none in ${d.hours} h)` : ''}</Figure>}
            {s.never > 0 && <Figure n={s.never} tone="bad" testid="sum-never">{hasGaps(d) ? 'without a backup we could find' : 'never backed up'}</Figure>}
            {open > 0 && <Figure n={open} testid="sum-unknown">not known</Figure>}
          </Cell>
        )}
        {noJob && (
          <Cell title="Backup jobs" testid="cell-jobs">
            {s.uncovered == null ? <li className="text-sm leading-7" data-testid="sum-uncovered">How many are not covered by a job: unknown</li>
              : s.uncovered > 0 && <Figure n={s.uncovered} tone="warn" testid="sum-uncovered">not covered by a job{d.jobs_known ? '' : '; there may be more, because a disabled job also counts as cover'}</Figure>}
            {s.paused > 0 && <Figure n={s.paused} tone="warn" testid="sum-paused">covered only by a disabled job</Figure>}
          </Cell>
        )}
        {v && (
          <Cell title="Newest backups" testid="cell-verified">
            <Figure n={v.ok} of={v.total} tone={all(v.ok, v.total)} testid="sum-verified">verified</Figure>
            {v.failed > 0 && <Figure n={v.failed} tone="bad" testid="sum-failed">failed</Figure>}
          </Cell>
        )}
        {copyCounts(c, d).map((l) => (l.unread ? l.total > 0 && (
          <Cell key={l.key} title={l.label} testid={`cell-unread-${l.key}`}><Figure n={l.total} testid="copies-unknown">copies unknown</Figure></Cell>
        ) : (
          <Cell key={l.key} title={l.label} testid={`cell-copy-${l.key}`}>
            {!(l.states.unchecked > 0 && !l.states.synced) && <Figure n={l.states.synced} of={l.total} tone={all(l.states.synced, l.total)} testid="copy-synced">synced</Figure>}
            {COUNTED.map(([k, tone, words = k]) => l.states[k] > 0 && <Figure key={k} n={l.states[k]} tone={tone} testid={`copy-${k}`}>{words}</Figure>)}
            {l.present > 0 && <Figure small n={l.verified} of={l.present} testid="copy-verified">copies verified</Figure>}
            {l.verifyFailed > 0 && <Figure small n={l.verifyFailed} tone="bad" testid="copy-verify-failed">failed</Figure>}
          </Cell>
        )))}
        {!c && !loading && <li className="self-center"><Chip data-testid="copies-unread">Copies unknown</Chip></li>}
        {c && !c.configured && <li className="self-center"><Chip data-testid="copies-off">Backup server: not connected</Chip></li>}
      </ul>
    </section>
  )
}

/** Did the jobs run? One line of chips. `c` null: the backup server's jobs could not be read. */
function LastRun({ d, c, loading, at }) {
  const { items, syncs, nextSync } = lastRuns(d, c)
  const shown = loading ? items.filter((i) => i.kind === 'Backup') : items
  return (
    <section aria-labelledby="bk-last-run" className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm" data-testid="last-run">
      <h2 id="bk-last-run" className="font-semibold">Last run</h2>
      <ul className="contents">
        {shown.map((i, n) => (
          <li key={n} data-testid="last-run-item" data-kind={i.kind} data-state={i.state} className="inline-flex flex-wrap items-center gap-x-1.5">
            <span>{i.kind}{i.name ? <span className="font-medium"> {i.name}</span> : null}</span>
            <Chip tone={i.tone}>{i.label}</Chip>
            {i.at != null && <span className={`${mono} text-xs`}>{i.state === 'running' && <span className="font-sans">since </span>}{formatShort(i.at, at)}</span>}
            {i.why && <span className="text-xs" data-testid="run-why">{i.why}</span>}
          </li>
        ))}
        {loading && <li role="status" className={muted} data-testid="copies-loading">Reading the backup servers…</li>}
        {syncs > 0 && (
          <li data-testid="next-sync" className="inline-flex items-center gap-x-1.5">
            <span>{nextSync != null && nextSync < at ? 'Next sync was due' : 'Next sync'}</span>
            {nextSync == null ? <Chip>Unknown</Chip> : <span className={`${mono} text-xs`}>{formatShort(nextSync, at)}</span>}
          </li>
        )}
      </ul>
    </section>
  )
}

/** @param {{ last: any, at: number, state: string, why?: string|null }} p */
function Age({ last, at, state, why }) {
  if (state === 'unknown') return <><span className={mono}>{formatDuration(Math.max(0, at - last.ctime))}</span><span className={`block max-w-[18rem] whitespace-normal text-xs ${muted}`} data-testid="unknown-why">Newer ones not known: {why}</span></>
  if (inFuture(last, at)) return <><Mark tone="warn" icon={AlertTriangle}>Dated in the future</Mark>{state === 'late' ? <span className="block text-xs">late: no other recent one</span> : null}</>
  if (state !== 'late') return <span className={mono}>{formatDuration(Math.max(0, at - last.ctime))}</span>
  return <><Mark tone="warn" icon={AlertTriangle}><span><span className={mono}>{formatDuration(at - last.ctime)}</span>, late</span></Mark>{why ? <span className="block max-w-[18rem] whitespace-normal text-xs" data-testid="late-why">{why}</span> : null}</>
}

/** @param {{ last: any, at: number, state: string, gaps?: boolean, why?: string|null, span?: number }} p `gaps`: a storage could not be read */
function BackupCells({ last, at, state, gaps = false, why, span }) {
  if (!last) {
    const text = state === 'unknown' ? 'Unknown' : state === 'template' ? 'None' : gaps ? 'None found' : 'Never'
    return <><td rowSpan={span} className={td}>{state === 'never' ? <Mark tone="bad" icon={XCircle}>{text}</Mark> : <span className={muted}>{text}</span>}{state === 'unknown' && why && <span className={`block max-w-[18rem] text-xs ${muted}`} data-testid="unknown-why">{why}</span>}</td><td rowSpan={span} className={`${td} ${muted}`}>—</td></>
  }
  return <><td rowSpan={span} className={`${td} whitespace-nowrap ${mono}`}>{formatTimestamp(last.ctime)}</td><td rowSpan={span} className={`${td} whitespace-nowrap`}><Age last={last} at={at} state={state} why={why} /></td></>
}

function JobsCell({ g, jobs, known, paused }) {
  if (paused) return <Mark tone={g.template ? 'none' : 'warn'} icon={g.template ? null : AlertTriangle}>Disabled job only</Mark>
  const listed = g.jobs.map((id) => {
    const label = shortJobLabel(jobs.get(id), id)
    return <span key={id} className="block whitespace-nowrap">{jobs.has(id) ? <a href={`#${encodeURIComponent(`job-${id}`)}`} className={`underline ${link}`}>{label}</a> : label}</span>
  })
  if (g.covered === false) return <><Mark tone={g.template ? 'none' : 'warn'} icon={g.template ? null : AlertTriangle}>No job</Mark>{listed}</>
  if (listed.length) return <>{listed}{g.covered == null && <span className={`block text-xs ${muted}`}>Proxmox could not confirm it</span>}</>
  if (g.covered && !known) return <span className={muted}>Unknown: a disabled job also counts</span>
  return <span className={muted}>{g.covered ? 'Covered, job not identified' : 'Unknown'}</span>
}

/** One place's line in the Copies column: its name, its chips (`note` follows the first), and the reason when there is one. */
function CopyLine({ label, chips, note = null, why = null }) {
  return (
    <div className="flex items-start gap-2">
      <span className="min-w-[4.5rem] shrink-0 whitespace-nowrap">{label}</span>
      <div>
        <span className="flex flex-wrap items-center gap-1">{chips.map((x, i) => <Fragment key={x.label}><Chip tone={x.tone}>{x.label}</Chip>{i === 0 && note}</Fragment>)}</span>
        {why && <span className="mt-0.5 block text-xs" data-testid="copy-why">{why}</span>}
      </div>
    </div>
  )
}

function Points({ n, first, at }) {
  if (n == null) return <span className={muted}>Unknown</span>
  return <span className="whitespace-nowrap"><span className={mono}>{n}</span>{n > 0 && first != null && <> · since <span className={mono}>{formatDate(first, at)}</span></>}</span>
}

/** Why a primary place has no figures; its server's own line says it when the whole server was not read. */
const unreadWhy = (c, { loc, copy }) => (loc.role === 'primary' && copy.count == null && c.servers.some((s) => s.id === loc.server && s.known) ? c.errors.find((e) => e.location === loc.key)?.error ?? 'It could not be read' : null)

/** The lines of one guest: every place its backups are in, the primary first. */
function linesOf({ g, copies, c, known, at }) {
  // Nothing is said about the guest, so no colour says that it is well or late; a failed verification stays what it is.
  const calm = (chips) => (g.unknown ? chips.map((x) => (x.tone === 'bad' ? x : { ...x, tone: 'none' })) : chips)
  const lines = copies.map((x) => {
    const waits = x.loc.role === 'copy' && copyState(x.copy) === 'waiting' ? nextSyncOf(c, x.loc) : null
    return {
      key: x.loc.key,
      copy: <CopyLine label={labelOf(c, x.loc)} chips={calm(copyChips(x))} why={x.copy.why ?? unreadWhy(c, x)} note={waits != null && <span className="whitespace-nowrap text-xs">next sync <span className={mono}>{formatShort(waits, at)}</span></span>} />,
      points: <Points n={x.copy.count} first={x.copy.first} at={at} />,
    }
  })
  // What Proxmox lists, when no line above shows it: no backup server is connected, or the backup is on another storage.
  if (known && g.last && lastIsElsewhere(g, copies)) {
    const place = lastIsIn(g, copies)
    const line = {
      key: place?.loc.key ?? 'last', copy: <CopyLine label={place ? labelOf(c, place.loc) : g.last.location} chips={calm(lastChips(g.last))} why={place ? unreadWhy(c, place) : null} />,
      points: <span className="whitespace-nowrap"><span className={mono}>{g.count}</span>{copies.length > 0 && ' on all storages'}</span>,
    }
    if (place) lines[copies.indexOf(place)] = line
    else lines.unshift(line)
  }
  const sure = known && !g.unknown
  if (!lines.length) lines.push({ key: 'none', copy: <span className={muted}>{sure ? '—' : 'Unknown'}</span>, points: sure ? <span className={mono}>{g.count}</span> : <span className={muted}>—</span> })
  return lines
}

const bodyRow = 'border-b border-slate-100 last:border-0 dark:border-white/[0.06]'
/** One line's two cells. `first`: it is in the row of the guest itself. */
function CopyCells({ line, first = false }) {
  const pad = first ? td : 'px-3 pb-1.5 align-top'
  return <><td className={first ? `${pad} min-w-[16rem]` : pad} data-testid="copy-line" data-location={line.key}>{line.copy}</td><td className={pad}>{line.points}</td></>
}

/** Why a guest is late: the run that passed it by, or, when the API names none, the time that has passed. */
function lateWhy(g, jobs, hours) {
  if (!g.late_why) return `No backup in ${hours} h`
  return g.late_job ? `${shortJobLabel(jobs.get(g.late_job), g.late_job)}: ${g.late_why}` : g.late_why
}

function Guests({ d, c, at, jobs, loading, old }) {
  const [problems, setProblems] = useState(false)
  const [q, setQ] = useState('')
  const [params, setParams] = useSearchParams()
  const show = Object.hasOwn(SHOW, params.get('show') ?? '') ? params.get('show') : null
  const rows = useMemo(() => guestRows(d, c, { problems, q, show }), [d, c, problems, q, show])
  const paused = useMemo(() => onlyDisabled(d), [d])
  const copiesOf = useMemo(() => copiesByGuest(c, d), [c, d])
  const unknown = unknowns(d, c, { loading, old })
  return (
    <Section id="bk-guests" title="Guests">
      <div className="flex flex-wrap items-center gap-3">
        <label className="relative">
          <span className="sr-only">Filter guests by name or ID</span>
          <Search aria-hidden="true" className={`pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 ${muted}`} />
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name or ID" className={`w-56 pl-8 ${input}`} data-testid="guests-filter" />
        </label>
        <button type="button" role="switch" aria-checked={problems} onClick={() => setProblems(!problems)} data-testid="problems-only" className={`inline-flex items-center gap-2 rounded-lg px-1.5 py-1 text-sm font-medium ${focusRing}`}>
          <span aria-hidden="true" className={`inline-flex h-5 w-9 items-center rounded-full px-0.5 ring-1 ring-inset ${ease} ${problems ? 'justify-end bg-cobalt ring-cobalt' : 'justify-start bg-slate-200 ring-slate-500 dark:bg-well dark:ring-slate-400'}`}>
            <span className={`h-4 w-4 rounded-full ${problems ? 'bg-white' : 'bg-slate-600 dark:bg-slate-300'}`} />
          </span>
          Problems only
        </button>
        {show && (
          <button type="button" className={btnNeutral} aria-label={`${SHOW[show].label}, remove this filter`} data-testid="guests-show" onClick={() => setParams((p) => { p.delete('show'); return p }, { replace: true })}>
            {SHOW[show].label}<X aria-hidden="true" className="h-4 w-4" />
          </button>
        )}
        <span role="status" className={`text-sm ${muted}`} data-testid="guests-count"><span className={mono}>{rows.length}</span> of <span className={mono}>{d.guests.length}</span> shown</span>
      </div>
      <Table label="Guests" testid="backups-guests" groups heads={['Guest', 'Last backup', 'Age', 'Copies', 'Restore points', 'Jobs']}>
        {rows.map((g) => {
          const state = freshness(g, d.known)
          const [first, ...rest] = linesOf({ g, copies: copiesOf(g.vmid), c, known: d.known, at })
          const span = rest.length ? rest.length + 1 : undefined
          return (
            <tbody key={g.vmid} data-testid="backups-guest" data-vmid={g.vmid} data-state={state} className={bodyRow}>
              <tr>
                <th scope="row" rowSpan={span} className={`${td} text-left font-normal`}>
                  <Link to={`/guests/${g.vmid}/backups`} className={`font-medium ${link}`}>{g.name ?? `VM ${g.vmid}`}</Link>
                  <span className={`block whitespace-nowrap text-xs ${muted}`}>{g.type === 'lxc' ? 'CT' : 'VM'} <span className={mono}>{g.vmid} · {g.node}</span>{g.template ? ' · template' : ''}</span>
                </th>
                <BackupCells last={d.known ? g.last : null} at={at} state={state} gaps={hasGaps(d)} why={state === 'unknown' ? unknownWhy(g) : lateWhy(g, jobs, d.hours)} span={span} />
                <CopyCells line={first} first />
                <td rowSpan={span} className={td}><JobsCell g={g} jobs={jobs} known={d.jobs_known} paused={paused(g)} /></td>
              </tr>
              {rest.map((l) => <tr key={l.key}><CopyCells line={l} /></tr>)}
            </tbody>
          )
        })}
        {rows.length === 0 && <tbody><tr><td colSpan={6} className={`px-3 py-6 text-center ${muted}`} data-testid="guests-none">{!d.guests.length ? 'This cluster has no guests.' : q.trim() ? 'No guest matches the filter.' : unknown.length ? `No known problem. Unknown: ${unknown.join('; ')}.` : show ? SHOW[show].none : 'No guest has a problem.'}</td></tr></tbody>}
      </Table>
    </Section>
  )
}

function NotCovered({ d }) {
  const { guests, paused, templates, unknown } = notCovered(d)
  if (!guests.length && !templates.length && !paused.length) {
    return unknown ? <Notice tone="info" testid="uncovered-unknown">Which guests no backup job covers is unknown: Proxmox's list could not be read{d.jobs_why ? ` (${d.jobs_why})` : ''}.</Notice> : null
  }
  const list = (gs) => gs.map((g, i) => <span key={g.vmid}>{i ? ', ' : ''}<Link to={`/guests/${g.vmid}/backups`} className={`font-medium underline ${link}`}>{g.name ?? `VM ${g.vmid}`}</Link> (<span className={mono}>{g.vmid}</span>)</span>)
  return (
    <Notice tone={guests.length || paused.length ? 'warn' : 'info'} testid="uncovered">
      <h2 className="font-semibold">Not covered by any job</h2>
      {guests.length > 0 && <p>No scheduled job backs up {list(guests)}. A recent backup of such a guest was made by hand and will not repeat.</p>}
      {paused.length > 0 && <p data-testid="uncovered-paused">Only a disabled job names {list(paused)}, so nothing backs {paused.length === 1 ? 'it' : 'them'} up on a schedule.</p>}
      {templates.length > 0 && <p>{guests.length ? 'Also templates' : 'Templates only'}: {list(templates)}.</p>}
      {unknown && <p>For some other guests it is unknown.</p>}
    </Notice>
  )
}

const RUN_MARK = { ok: ['good', CheckCircle2], warnings: ['warn', AlertTriangle], failed: ['bad', XCircle], running: ['none', Loader2], unknown: ['none', CircleHelp] }

function JobRow({ j, nameOf }) {
  const run = runOf(j.last)
  const [tone, icon] = run.state === 'ok' && run.why ? ['warn', AlertTriangle] : RUN_MARK[run.state]
  return (
    <tr id={`job-${j.id}`} tabIndex={-1} className="scroll-mt-24 outline-none target:bg-cobalt-tint dark:target:bg-cobalt-soft/10" data-testid="backups-job" data-job={j.id} data-state={run.state}>
      <th scope="row" className={`${td} text-left font-normal`}><span className="font-medium">{jobLabel(j, j.id)}</span>{j.comment?.trim() && <span className={`block text-xs ${mono} ${muted}`}>{j.id}</span>}</th>
      <td className={td}>{j.enabled ? 'Yes' : <Mark tone="warn" icon={AlertTriangle}>Disabled</Mark>}</td>
      <td className={`${td} whitespace-nowrap ${mono}`}>{j.schedule ?? '—'}</td>
      <td className={`${td} whitespace-nowrap`}>{!j.enabled ? <span className={muted}>None, disabled</span> : j.next_run ? <span className={mono}>{formatTimestamp(j.next_run)}</span> : <span className={muted}>Unknown</span>}</td>
      <td className={td}>{j.storage ?? '—'}</td>
      <td className={td}>{j.mode ?? '—'}</td>
      <td className={`${td} min-w-[14rem]`}>
        {selectionText(j, nameOf)}
        {j.guests.length === 0 ? <span className={`block text-xs ${muted}`}>{j.enabled ? 'Covers no guest now' : 'Covers no guest while it is disabled'}</span> : (
          <details className="text-xs"><summary className={`cursor-pointer rounded ${focusRing}`}>{j.guests.length} guest{j.guests.length === 1 ? '' : 's'}</summary><p className={muted}>{j.guests.map(nameOf).join(', ')}</p></details>
        )}
      </td>
      <td className={`${td} min-w-[12rem]`}>
        <Mark tone={tone} icon={icon} data-testid="job-result">{run.label}</Mark>
        {j.last?.started != null && <span className={`block text-xs ${muted}`}>started <span className={mono}>{formatTimestamp(j.last.started)}</span>{j.last.ended != null && <>, took <span className={mono}>{formatDuration(j.last.ended - j.last.started)}</span></>}</span>}
        {run.why && <span className="block text-xs" data-testid="job-why">{run.why}</span>}
        {j.last?.upid && <Link to={`/activity?task=${encodeURIComponent(j.last.upid)}`} className={`text-xs underline ${link}`} aria-label={`Task log of ${jobLabel(j, j.id)}`}>task log</Link>}
      </td>
    </tr>
  )
}

function Jobs({ d, nameOf }) {
  return (
    <Section id="bk-jobs" title="Jobs" sub="View only. Backups started by hand are not counted as runs. Change backup jobs in Proxmox: Datacenter → Backup.">
      {!d.jobs_known ? <Notice tone="info" testid="jobs-unknown">The backup jobs are unknown: {d.jobs_why ?? 'Proxmox did not answer'}.</Notice>
        : d.jobs.length === 0 ? <Notice testid="jobs-none">This cluster has no backup job: nothing is backed up on a schedule.</Notice> : (
          <Table label="Backup jobs" testid="backups-jobs" heads={['Job', 'Enabled', 'Schedule', 'Next run', 'Storage', 'Mode', 'Guests', 'Last scheduled run']}>
            {d.jobs.map((j) => <JobRow key={j.id} j={j} nameOf={nameOf} />)}
          </Table>
        )}
      {d.jobs_known && d.jobs.length > 0 && <p className={`text-xs ${muted}`} data-testid="jobs-limits">OK can be wrong if a job was changed, or a node left the cluster, since the run.</p>}
    </Section>
  )
}

/** One job of a backup server: its state, when it ended, and when it runs next. */
function PbsJob({ job, name = null, at, took = false }) {
  if (!job) return <span className={muted}>No job</span>
  const run = runChip(job.last)
  const { started, ended } = job.last ?? {}
  return (
    <div className="whitespace-nowrap" data-testid="pbs-job" data-state={run.state}>
      <Chip tone={run.tone}>{run.label}</Chip>{run.at != null && <span className={`ml-1.5 text-xs ${mono}`}>{run.state === 'running' && <span className="font-sans">since </span>}{formatShort(run.at, at)}</span>}
      {run.why && <span className="block min-w-[12rem] max-w-[18rem] whitespace-normal text-xs" data-testid="run-why">{run.why}</span>}
      {took && started != null && ended != null && <span className="block text-xs">took <span className={mono}>{formatDuration(ended - started)}</span></span>}
      <span className={`block text-xs ${muted}`}>{name && <span className={`block ${mono}`}>{name}</span>}{job.next_run == null ? (job.schedule ? 'next run unknown' : 'no schedule') : <>{job.next_run < at ? 'was due' : 'next'} <span className={mono}>{formatShort(job.next_run, at)}</span></>}</span>
    </div>
  )
}
const PbsJobs = ({ jobs, at }) => (jobs.length ? <div className="space-y-1">{jobs.map((j) => <PbsJob key={j.id} job={j} name={j.id} at={at} />)}</div> : <PbsJob job={null} at={at} />)

function DatastoreRow({ c, server, ds, at }) {
  const label = placeLabel(c, server.id, ds)
  const syncs = syncsOfStore(c, server.id, ds.store)
  const { used, total } = ds.disk ?? {}
  return (
    <tr data-testid="datastore" data-store={ds.store}>
      <th scope="row" className={`${td} whitespace-nowrap text-left font-medium`}>{server.name}{server.version && <span className={`block text-xs font-normal ${mono} ${muted}`}>{server.version}</span>}</th>
      <td className={td}>{label}{label !== ds.store && <span className={`block text-xs ${mono} ${muted}`}>{ds.store}</span>}</td>
      <td className={td}>{ds.backend ?? <span className={muted}>Unknown</span>}</td>
      <td className={`${td} whitespace-nowrap`}>{ds.backend === 's3' && 'cache: '}{used == null || total == null ? <span className={muted}>Unknown</span> : <><span className={mono}>{formatBytes(used)}</span> of <span className={mono}>{formatBytes(total)}</span></>}</td>
      <td className={`${td} whitespace-nowrap`}>{ds.stored ? <><span className={mono}>{formatBytes(ds.stored.bytes)}</span><span className={`block text-xs ${muted}`}>as of <span className={mono}>{formatShort(ds.stored.at, at)}</span></span></> : <span className={muted}>Unknown</span>}</td>
      <td className={td}><PbsJobs jobs={ds.verify} at={at} /></td>
      <td className={td}><PbsJobs jobs={ds.prune} at={at} /></td>
      <td className={td}><PbsJob job={gcOf(c, server.id, ds)} at={at} /></td>
      <td className={td}>{syncs.length ? <div className="space-y-1">{syncs.map((s) => <div key={s.id}><span className="block whitespace-nowrap text-xs">{syncName(c, s)}</span><PbsJob job={s} name={s.id} at={at} took /></div>)}</div> : <span className={muted}>—</span>}</td>
    </tr>
  )
}

function BackupServers({ c, at }) {
  const heads = ['Server', 'Datastore', 'Backend', 'Disk', 'Stored', 'Verify', 'Prune', 'Garbage collection', 'Sync']
  return (
    <Section id="bk-servers" title="Backup servers">
      <Table label="Backup servers" testid="backup-servers" heads={heads}>
        {c.servers.flatMap((server) => (!server.known || !server.datastores.length
          ? [<tr key={server.id} data-testid="server-unread"><th scope="row" className={`${td} whitespace-nowrap text-left font-medium`}>{server.name}</th><td colSpan={heads.length - 1} className={td}>{server.known ? (keptBack() ? 'No datastore of this cluster' : 'No datastore that this token may see') : <><Chip>Unknown</Chip> {server.why ?? 'It could not be read'}</>}</td></tr>]
          : server.datastores.map((ds) => <DatastoreRow key={`${server.id}/${ds.store}`} c={c} server={server} ds={ds} at={at} />)))}
      </Table>
    </Section>
  )
}

/** The lines of a deleted guest: as a guest's, and that its copies are unknown when nothing above says so and there may be some. */
function deletedLines({ g, c, at, copiesOld }) {
  const lines = g.backup || g.copies.length ? linesOf({ g: g.backup ?? { last: null }, copies: g.copies, c, known: !!g.backup, at }) : []
  if (c?.deleted == null && !(noBackupServer(c) && !copiesOld) && !g.copies.some((x) => x.loc.role === 'copy')) lines.push({ key: 'copies', copy: <CopyLine label="Copies" chips={[{ label: 'Unknown', tone: 'none' }]} />, points: <Points n={null} /> })
  return lines
}

/** `old`: a refresh of one of the answers failed; `copiesOld`: of the one about the copies. */
function Deleted({ d, c, at, fleet, old, copiesOld }) {
  const [restore, setRestore] = useState(null)
  const gate = useWriteGate()
  const at_ = gate.allowed ? null : 'deleted-gate'
  const rows = useMemo(() => deletedRows(d, c, { old }), [d, c, old])
  const title = 'Deleted guests with kept backups'
  const unread = !(rows.length ? allDeletedRead(d, c, { old }) : d.known) && <p className={`text-sm ${muted}`} data-testid="deleted-unknown">{!rows.length ? 'Unknown while the backups cannot be read.' : `${d.known ? 'Not everything was read' : 'What Proxmox lists is unknown'}: there may be more.`}</p>
  if (!rows.length) {
    const none = hasGaps(d) ? 'None on the storages that could be read.' : `None: every backup belongs to a guest of this cluster${allCopiesRead(c) && !old ? '' : ', on the storages that Proxmox read'}.`
    return <Section id="bk-deleted" title={title}>{unread || <p className={`text-sm ${muted}`} data-testid="deleted-none">{none}</p>}</Section>
  }
  return (
    <Section id="bk-deleted" title={title} sub="No guest of this cluster has these ids now. The name comes from the backup's notes. If another cluster keeps its backups in the same PBS datastore and namespace, they may be its guests.">
      {/* UI-03: one visible note that every row's button points at */}
      {!gate.allowed && <p id="deleted-gate" data-testid="deleted-gate" className={`text-sm ${muted}`}>You can look, not change: {gate.reason}.</p>}
      {unread}
      <Table label="Deleted guests" testid="backups-deleted" groups heads={['Guest', 'Last backup', 'Age', 'Size', 'Copies', 'Restore points', 'Encrypted', 'Restore']}>
        {rows.map((g) => {
          const [first, ...rest] = deletedLines({ g, c, at, copiesOld })
          const span = rest.length ? rest.length + 1 : undefined
          return (
            <tbody key={g.key} data-testid="backups-deleted-row" data-vmid={g.vmid} data-type={g.type} className={bodyRow}>
              <tr>
                <th scope="row" rowSpan={span} className={`${td} text-left font-normal`}><span className="font-medium">{g.name ?? 'Name unknown'}</span><span className={`block whitespace-nowrap text-xs ${muted}`}>was {g.type.toUpperCase()} <span className={mono}>{g.vmid}</span></span></th>
                <BackupCells last={g.last} at={at} state={g.last ? 'deleted' : 'unknown'} span={span} />
                <td rowSpan={span} className={`${td} whitespace-nowrap ${mono}`}>{g.last?.size ? formatBytes(g.last.size) : '—'}</td>
                <CopyCells line={first} first />
                <td rowSpan={span} className={td}>{g.last?.encrypted == null ? <span className={muted}>Unknown</span> : g.last.encrypted ? 'Yes' : 'No'}</td>
                <td rowSpan={span} className={td}>
                  <GatedButton className={btnNeutral} testid="deleted-restore" reasonAt={at_} label={`Restore ${g.name ?? 'guest'} (${g.vmid}), ${g.type.toUpperCase()}`} tip="Restores the newest backup to a new VM."
                    reason={g.noRestore ?? (g.type === 'ct' ? 'container backups are out of scope' : fleet ? null : 'The cluster is still loading')} onClick={() => setRestore(g.backup)}><RotateCcw aria-hidden="true" className="h-4 w-4" />Restore…</GatedButton>
                </td>
              </tr>
              {rest.map((l) => <tr key={l.key}><CopyCells line={l} /></tr>)}
            </tbody>
          )
        })}
      </Table>
      {restore && fleet && <RestoreDialog backup={restorable(restore)} vm={null} fleet={fleet} onClose={() => setRestore(null)} />}
    </Section>
  )
}

export default function Backups() {
  const fleet = useOutletContext()
  const q = usePolling(() => getClusterBackups(), [currentCluster()], REFRESH_MS)
  const copies = usePolling(() => getBackupCopies().then(checkedCopies), [currentCluster()], REFRESH_MS)
  const d = q.data
  const jobs = useMemo(() => new Map((d?.jobs ?? []).map((j) => [j.id, j])), [d])
  const nameOf = useMemo(() => {
    const m = new Map((d?.guests ?? []).map((g) => [g.vmid, g.name]))
    return (id) => m.get(id) ?? `VM ${id}`
  }, [d])
  const head = <h1 className="text-2xl font-semibold">Backups</h1>
  if (q.error) return <div className="space-y-4">{head}<PageError error={q.error} /></div>
  if (!d) return <div className="space-y-4">{head}<p role="status" className={muted} data-testid="backups-loading">Reading the backups and the backup jobs…</p></div>
  const at = d.at ?? Date.now() / 1000
  const c = copies.data ?? null
  const copiesError = copies.lastError
  const old = !!(q.lastError || (c && copiesError))
  return (
    <div className="space-y-6" data-testid="backups-page">
      <div className="space-y-3">
        {head}
        <Summary d={d} c={c} loading={copies.loading} />
        {c?.configured !== false && <LastRun d={d} c={c} loading={copies.loading} at={c?.at ?? at} />}
        {copiesError && <Notice testid="copies-failed">{c ? `The last refresh of the copies failed (${String(copiesError.message ?? copiesError)}). They are shown as of ${formatTimestamp(c.at)}.` : `The copies are unknown: ${String(copiesError.message ?? copiesError)}.`}</Notice>}
        {noticeErrors(c).length > 0 && <Notice testid="copies-errors">{noticeErrors(c).map((e) => errorText(c, e)).join('; ')}.</Notice>}
        {q.lastError && <Notice testid="backups-refresh-failed">The last refresh failed ({String(q.lastError.message ?? q.lastError)}). This is the state of {formatTimestamp(at)}.</Notice>}
        {d.errors.length > 0 && (
          <Notice testid="backups-errors">
            <p>Could not read {d.errors.map((e) => `${e.storage}: ${e.error}`).join('; ').replace(/\.?$/, '.')}{d.known ? ' Backups that are only there are missing here: a guest shown as late or never backed up may have one.' : ''}</p>
          </Notice>
        )}
        <UnreadBackups unread={d.unread} cid={currentCluster()} />
        <NotCovered d={d} />
      </div>
      <Guests d={d} c={c} at={at} jobs={jobs} loading={copies.loading} old={old} />
      <Jobs d={d} nameOf={nameOf} />
      {hasCopies(c) && <BackupServers c={c} at={c.at ?? at} />}
      <Deleted d={d} c={c} at={at} fleet={fleet.data} old={old} copiesOld={!!copiesError} />
      <p className={`text-xs ${muted}`} data-testid="backups-asof">Backups as listed at {formatTimestamp(at)}; the list is read again after 5 minutes{d.stale ? ' (stale: the last good answer)' : ''}{hasCopies(c) ? `. Copies as read at ${formatTimestamp(c.at)}${c.stale ? ' (stale: the last good answer)' : ''}` : ''}</p>
    </div>
  )
}
