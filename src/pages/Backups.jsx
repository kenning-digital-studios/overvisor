// SPDX-License-Identifier: AGPL-3.0-or-later
// Backups (BKP-01): every guest's last backup with the problems first, the guests no job covers, the backup jobs (view
// only) and the backups kept of deleted guests, whose Restore is the page's only action. Everything comes from
// GET /cluster/backups. What could not be read is said to be unknown; it never looks like good news.
import { AlertTriangle, CheckCircle2, CircleHelp, Loader2, RotateCcw, XCircle } from 'lucide-react'
import { useMemo, useState } from 'react'
import { GatedButton, useWriteGate } from '../components/Gated'
import { RestoreDialog } from '../components/VmOps'
import { PageError, btnNeutral, card, focusRing, hairline, muted } from '../components/ui'
import { IS_LIVE, getClusterBackups } from '../data'
import { freshness, inFuture, isContainerBackup, jobLabel, notCovered, onlyDisabled, restorable, runOf, selectionText, sortGuests, summarize } from '../lib/backups'
import { currentCluster } from '../lib/cluster'
import { formatBytes, formatDuration } from '../lib/format'
import { Link, useOutletContext } from '../lib/router'
import { formatTimestamp } from '../lib/time'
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

/** A table that scrolls sideways by itself when the window is narrow; the keyboard can reach and scroll it. */
function Table({ label, heads, testid, children }) {
  return (
    <div role="region" aria-label={`${label} (scrolls sideways when wider than the window)`} tabIndex={0} data-scroll-region="x" className={`relative overflow-x-auto ${card} ${focusRing}`}>
      <table className="w-full text-left text-sm" data-testid={testid}>
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}><tr>{heads.map((h) => <th key={h} scope="col" className={th}>{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">{children}</tbody>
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

function Summary({ d }) {
  const s = summarize(d)
  const cell = (key, value, label, tone) => (
    <li key={key} data-testid={`sum-${key}`} className="flex items-baseline gap-1.5">
      {value == null ? <span className="text-sm">How many are {label}: unknown</span>
        : <><span className={`text-lg font-semibold ${mono} ${value ? TONE[tone] : ''}`}>{value}</span><span className="text-sm">{label}</span></>}
    </li>
  )
  return (
    <section aria-label="Summary" className={`px-4 py-3 ${card}`} data-testid="backups-summary">
      {d.known ? null : <p className="mb-1.5 text-sm font-medium" data-testid="backups-unknown">The backups are unknown: {d.why ?? 'no backup storage could be read'}.</p>}
      <ul className="flex flex-wrap gap-x-6 gap-y-1">
        {d.known && cell('fresh', s.fresh, `of ${s.total} guests fresh${s.freshFailed ? `, ${s.freshFailed} of them failed verification` : ''}`, s.freshFailed ? 'warn' : 'good')}
        {d.known && cell('late', s.late, `late (none in ${d.hours} h)`, 'warn')}
        {d.known && cell('never', s.never, d.errors.length ? 'without a backup we could find' : 'never backed up', 'bad')}
        {cell('uncovered', s.uncovered, `not covered by a job${!d.jobs_known && s.uncovered != null ? '; there may be more, because a disabled job also counts as cover' : ''}`, 'warn')}
        {s.paused > 0 && cell('paused', s.paused, 'covered only by a disabled job', 'warn')}
        {d.known && cell('failed', s.failed, 'whose newest backup failed verification', 'bad')}
      </ul>
    </section>
  )
}

/** @param {{ last: any, at: number, state: string, gaps?: boolean }} p `gaps`: a storage could not be read */
function LastCells({ last, at, state, gaps = false }) {
  if (!last) {
    const text = state === 'unknown' ? 'Unknown' : state === 'template' ? 'None' : gaps ? 'None found' : 'Never'
    return <><td className={td}>{state === 'never' ? <Mark tone="bad" icon={XCircle}>{text}</Mark> : <span className={muted}>{text}</span>}</td>{[1, 2, 3, 4, 5].map((i) => <td key={i} className={`${td} ${muted}`}>—</td>)}</>
  }
  return (
    <>
      <td className={`${td} whitespace-nowrap ${mono}`}>{formatTimestamp(last.ctime)}</td>
      <td className={`${td} whitespace-nowrap`}>{inFuture(last, at) ? <><Mark tone="warn" icon={AlertTriangle}>Dated in the future</Mark>{state === 'late' ? <span className="block text-xs">late: no other recent one</span> : null}</>
        : state === 'late' ? <Mark tone="warn" icon={AlertTriangle}><span><span className={mono}>{formatDuration(at - last.ctime)}</span>, late</span></Mark> : <span className={mono}>{formatDuration(Math.max(0, at - last.ctime))}</span>}</td>
      <td className={`${td} whitespace-nowrap ${mono}`}>{last.size ? formatBytes(last.size) : '—'}</td>
      <td className={td}>{last.verified === 'ok' ? <Mark tone="good" icon={CheckCircle2}>OK</Mark> : last.verified === 'failed' ? <Mark tone="bad" icon={XCircle}>Failed</Mark> : <span className={muted}>Not verified</span>}</td>
      <td className={td}>{last.encrypted == null ? <span className={muted}>Unknown</span> : last.encrypted ? 'Yes' : 'No'}</td>
      <td className={td}>{last.location}</td>
    </>
  )
}

function JobsCell({ g, jobs, known, paused }) {
  if (paused) return <Mark tone={g.template ? 'none' : 'warn'} icon={g.template ? null : AlertTriangle}>Disabled job only</Mark>
  const listed = g.jobs.map((id) => <span key={id} className="block" title={id}>{jobLabel(jobs.get(id), id)}</span>)
  if (g.covered === false) return <><Mark tone={g.template ? 'none' : 'warn'} icon={g.template ? null : AlertTriangle}>No job</Mark>{listed}</>
  if (listed.length) return <>{listed}{g.covered == null && <span className={`block text-xs ${muted}`}>Proxmox could not confirm it</span>}</>
  if (g.covered && !known) return <span className={muted}>Unknown: a disabled job also counts</span>
  return <span className={muted}>{g.covered ? 'Covered, job not identified' : 'Unknown'}</span>
}

function Guests({ d, at, jobs }) {
  const rows = useMemo(() => sortGuests(d), [d])
  const paused = useMemo(() => onlyDisabled(d), [d])
  return (
    <Section id="bk-guests" title="Guests" sub="Problems first. Templates do not count as late.">
      <Table label="Guests" testid="backups-guests" heads={['Guest', 'Last backup', 'Age', 'Size', 'Verified', 'Encrypted', 'Location', 'Kept', 'Jobs']}>
        {rows.map((g) => {
          const state = freshness(g, d.known)
          return (
            <tr key={g.vmid} data-testid="backups-guest" data-vmid={g.vmid} data-state={state}>
              <th scope="row" className={`${td} text-left font-normal`}>
                <Link to={`/guests/${g.vmid}/backups`} className={`font-medium ${link}`}>{g.name ?? `VM ${g.vmid}`}</Link>
                <span className={`block whitespace-nowrap text-xs ${muted}`}>{g.type === 'lxc' ? 'CT' : 'VM'} <span className={mono}>{g.vmid} · {g.node}</span>{g.template ? ' · template' : ''}</span>
              </th>
              <LastCells last={d.known ? g.last : null} at={at} state={state} gaps={d.errors.length > 0} />
              <td className={`${td} ${mono}`}>{d.known ? g.count : '—'}</td>
              <td className={td}><JobsCell g={g} jobs={jobs} known={d.jobs_known} paused={paused(g)} /></td>
            </tr>
          )
        })}
        {rows.length === 0 && <tr><td colSpan={9} className={`px-3 py-6 text-center ${muted}`}>This cluster has no guests.</td></tr>}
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

const RUN_MARK = { ok: ['good', CheckCircle2], failed: ['bad', XCircle], running: ['none', Loader2], unknown: ['none', CircleHelp] }

function JobRow({ j, nameOf }) {
  const run = runOf(j.last)
  const [tone, icon] = run.state === 'ok' && run.why ? ['warn', AlertTriangle] : RUN_MARK[run.state]
  return (
    <tr data-testid="backups-job" data-job={j.id} data-state={run.state}>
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

function Deleted({ d, at, fleet }) {
  const [restore, setRestore] = useState(null)
  const gate = useWriteGate()
  const at_ = gate.allowed ? null : 'deleted-gate'
  if (!d.known) return <Section id="bk-deleted" title="Deleted guests with kept backups"><p className={`text-sm ${muted}`} data-testid="deleted-unknown">Unknown while the backups cannot be read.</p></Section>
  if (!d.deleted.length) return <Section id="bk-deleted" title="Deleted guests with kept backups"><p className={`text-sm ${muted}`} data-testid="deleted-none">{d.errors.length ? 'None on the storages that could be read.' : 'None: every backup belongs to a guest of this cluster.'}</p></Section>
  return (
    <Section id="bk-deleted" title="Deleted guests with kept backups" sub="No guest of this cluster has these ids now. The name comes from the backup's notes. If another cluster keeps its backups in the same PBS datastore and namespace, they may be its guests.">
      {/* UI-03: one visible note that every row's button points at */}
      {!gate.allowed && <p id="deleted-gate" data-testid="deleted-gate" className={`text-sm ${muted}`}>You can look, not change: {gate.reason}.</p>}
      <Table label="Deleted guests" testid="backups-deleted" heads={['Guest', 'Last backup', 'Age', 'Size', 'Verified', 'Encrypted', 'Location', 'Kept', 'Restore']}>
        {d.deleted.map((g) => (
          <tr key={g.vmid} data-testid="backups-deleted-row" data-vmid={g.vmid}>
            <th scope="row" className={`${td} text-left font-normal`}><span className="font-medium">{g.name ?? 'Name unknown'}</span><span className={`block text-xs ${muted}`}>was <span className={mono}>{g.vmid}</span></span></th>
            <LastCells last={g.last} at={at} state="deleted" />
            <td className={`${td} ${mono}`}>{g.count}</td>
            <td className={td}>
              <GatedButton className={btnNeutral} testid="deleted-restore" reasonAt={at_} label={`Restore ${g.name ?? 'guest'} (${g.vmid})`} tip="Restores the newest backup to a new VM."
                reason={isContainerBackup(g) ? 'container backups are out of scope' : fleet ? null : 'The cluster is still loading'} onClick={() => setRestore(g)}><RotateCcw aria-hidden="true" className="h-4 w-4" />Restore…</GatedButton>
            </td>
          </tr>
        ))}
      </Table>
      {restore && fleet && <RestoreDialog backup={restorable(restore)} vm={null} fleet={fleet} onClose={() => setRestore(null)} />}
    </Section>
  )
}

export default function Backups() {
  const fleet = useOutletContext()
  const q = usePolling(() => getClusterBackups(), [currentCluster()], REFRESH_MS)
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
  return (
    <div className="space-y-6" data-testid="backups-page">
      <div className="space-y-3">
        {head}
        <Summary d={d} />
        {q.lastError && <Notice testid="backups-refresh-failed">The last refresh failed ({String(q.lastError.message ?? q.lastError)}). This is the state of {formatTimestamp(at)}.</Notice>}
        {d.errors.length > 0 && (
          <Notice testid="backups-errors">
            <p>Could not read {d.errors.map((e) => `${e.storage}: ${e.error}`).join('; ').replace(/\.?$/, '.')}{d.known ? ' Backups that are only there are missing here: a guest shown as late or never backed up may have one.' : ''}</p>
          </Notice>
        )}
        <NotCovered d={d} />
      </div>
      <Guests d={d} at={at} jobs={jobs} />
      <Jobs d={d} nameOf={nameOf} />
      <Deleted d={d} at={at} fleet={fleet.data} />
      <p className={`text-xs ${muted}`} data-testid="backups-asof">Backups as listed at {formatTimestamp(at)}; the list is read again after 5 minutes{d.stale ? ' (stale: the last good answer)' : ''}</p>
    </div>
  )
}
