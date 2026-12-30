// SPDX-License-Identifier: AGPL-3.0-or-later
// Activity (OPS-01 §6): Overvisor's audit log (who asked for what, through the console) merged with the cluster's
// task history (what Proxmox did, by anyone), newest first. Filters, "Load more" pages (cursor), CSV of the same view.
// Viewers see the task history only: the audit log is for admins (the API leaves it out for others).
import { Download, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useOutletContext, useSearchParams } from '../lib/router'
import { TaskLogDialog } from '../components/TaskTray'
import { NotInData, PageError, btnNeutral, card, input, muted } from '../components/ui'
import { IS_LIVE, ops } from '../data'
import { ADMIN_GROUP_NAME, adminNeed } from '../lib/clusters'
import { seeTask } from '../lib/taskStore'
import { ctTaskWords, wordOf } from '../lib/tasks'
import { formatTimestamp } from '../lib/time'

const PAGE = 100
const FIELDS = ['user', 'vmid', 'node', 'type', 'failed']

const STATUS = {
  ok: 'text-emerald-800 dark:text-emerald-300', failed: 'font-semibold text-rose-700 dark:text-rose-300',
  warning: 'text-amber-800 dark:text-amber-300', running: 'text-cobalt-deep dark:text-cobalt-pale', unknown: 'text-slate-600 dark:text-slate-400',
}

export default function Activity() {
  const fleet = useOutletContext()
  const [params, setParams] = useSearchParams()
  const filters = Object.fromEntries(FIELDS.map((k) => [k, params.get(k) ?? '']))
  const [draft, setDraft] = useState(filters)
  const [rows, setRows] = useState([])
  const [cursor, setCursor] = useState(null)
  const [meta, setMeta] = useState({ audit: null, errors: [] })
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(false)
  const task = params.get('task')
  const key = FIELDS.map((k) => filters[k]).join('|')
  const query = { user: filters.user, vmid: filters.vmid, node: filters.node, type: filters.type, failed: filters.failed === '1' }

  const load = async (more) => {
    setLoading(true)
    setError(null)
    try {
      const r = await ops.activity({ ...query, limit: PAGE, cursor: more ? cursor : null })
      setRows((old) => (more ? [...old, ...r.data] : r.data))
      setCursor(r.next_cursor ?? null)
      setMeta({ audit: r.audit, errors: r.errors ?? [] })
    } catch (e) {
      setError(e)
    } finally {
      setLoading(false)
    }
  }
  useEffect(() => {
    setDraft(filters)
    if (IS_LIVE) load(false)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  const apply = (e) => {
    e.preventDefault()
    const next = new URLSearchParams()
    for (const k of FIELDS) if (draft[k]) next.set(k, draft[k])
    setParams(next)
  }
  const clear = () => setParams(new URLSearchParams())
  const nodes = fleet.data?.nodes.map((n) => n.node) ?? []

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="mr-auto text-2xl font-semibold">Activity</h1>
        {IS_LIVE && (
          <a href={ops.activityCsvUrl(query)} download className={btnNeutral} data-testid="activity-csv">
            <Download aria-hidden="true" className="h-4 w-4" />CSV
          </a>
        )}
      </div>
      {!IS_LIVE && <NotInData>The audit log and the task history come from the API; the example data have neither.</NotInData>}
      {IS_LIVE && (
        <form onSubmit={apply} className={`flex flex-wrap items-end gap-3 p-4 text-sm ${card}`} data-testid="activity-filters" aria-label="Filters">
          <label className="space-y-1"><span className="block">User</span><input value={draft.user} onChange={(e) => setDraft({ ...draft, user: e.target.value })} className={`w-48 ${input}`} placeholder="admin, root@pam" data-testid="filter-user" /></label>
          <label className="space-y-1"><span className="block">VMID</span><input value={draft.vmid} onChange={(e) => setDraft({ ...draft, vmid: e.target.value.replace(/\D/g, '') })} inputMode="numeric" className={`w-24 ${input}`} data-testid="filter-vmid" /></label>
          <label className="space-y-1"><span className="block">Node</span>
            <select value={draft.node} onChange={(e) => setDraft({ ...draft, node: e.target.value })} className={input} data-testid="filter-node">
              <option value="">Any</option>{nodes.map((n) => <option key={n} value={n}>{n}</option>)}
            </select></label>
          <label className="space-y-1"><span className="block">Type</span><input value={draft.type} onChange={(e) => setDraft({ ...draft, type: e.target.value })} className={`w-36 ${input}`} placeholder="vzdump, qmstart" data-testid="filter-type" /></label>
          <label className="flex items-center gap-2 pb-1.5"><input type="checkbox" checked={draft.failed === '1'} onChange={(e) => setDraft({ ...draft, failed: e.target.checked ? '1' : '' })} data-testid="filter-failed" />Failed only</label>
          <button type="submit" className={btnNeutral} data-testid="filter-apply">Apply</button>
          {FIELDS.some((k) => filters[k]) && <button type="button" className={btnNeutral} onClick={clear}><X aria-hidden="true" className="h-4 w-4" />Clear</button>}
        </form>
      )}
      {meta.audit === false && <p className={`text-sm ${muted}`} data-testid="activity-no-audit">The task history only: Overvisor's audit log {adminNeed() === ADMIN_GROUP_NAME ? 'is for' : 'needs'} {adminNeed()}.</p>}
      {meta.errors.length > 0 && <p className={`text-sm ${muted}`}>Could not read the task history of {meta.errors.map((e) => e.node ?? e).join(', ')}.</p>}
      {error && <PageError error={error} />}
      {IS_LIVE && (
        <div className={`overflow-x-auto ${card}`} data-scroll-region="x">
          <table className="w-full text-left text-sm" data-testid="activity-table">
            <thead className={`text-xs uppercase ${muted}`}><tr><th className="px-4 py-2">Time</th><th className="pr-3">Who</th><th className="pr-3">What</th><th className="pr-3">Target</th><th className="pr-3">Result</th><th className="pr-4">Detail</th></tr></thead>
            <tbody className="font-mono text-[13px] divide-y divide-slate-100 dark:divide-white/[0.06]">
              {rows.map((r) => (
                <tr key={r.key} data-testid="activity-row" data-source={r.source}>
                  <td className="whitespace-nowrap px-4 py-1.5 font-mono tabular-nums">{formatTimestamp(r.time)}</td>
                  <td className="pr-3">{r.user}{r.by && r.by !== r.user ? <span className={`block text-xs ${muted}`}>via {r.by}</span> : null}{r.source === 'overvisor' && <span className={`block text-xs ${muted}`}>overvisor</span>}</td>
                  <td className="pr-3">{ctTaskWords(r) ? <>{ctTaskWords(r)} <span className={`text-xs ${muted}`}>{r.action}</span></> : r.action}</td>
                  <td className="pr-3">{r.vmid ? <Link to={`/guests/${r.vmid}`} className="hover:underline">{wordOf({ type: r.task_type, id: r.vmid }, fleet.data?.guests)} {r.vmid}</Link> : null}{r.node ? <span className={muted}>{r.vmid ? ' on ' : ''}{r.node}</span> : null}</td>
                  <td className={`pr-3 ${STATUS[r.status] ?? ''}`}>{r.status}</td>
                  <td className="max-w-[28rem] pr-4">
                    {r.detail && <span className="block truncate" title={r.detail}>{r.detail}</span>}
                    {r.upid && <Link to={`/activity?${new URLSearchParams({ ...Object.fromEntries(params), task: r.upid })}`} className="text-xs underline-offset-2 hover:underline">task log</Link>}
                  </td>
                </tr>
              ))}
              {!loading && rows.length === 0 && !error && <tr><td colSpan={6} className={`px-4 py-6 text-center ${muted}`}>Nothing matches.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
      {IS_LIVE && (
        <div className="flex items-center gap-3">
          {cursor && <button type="button" className={btnNeutral} onClick={() => load(true)} disabled={loading} data-testid="activity-more">{loading ? 'Loading…' : 'Load more'}</button>}
          <span className={`text-sm ${muted}`} role="status">{loading ? 'Loading…' : `${rows.length} shown${cursor ? '' : ', all'}`}</span>
        </div>
      )}
      {task && <TaskFromUrl upid={task} guests={fleet.data?.guests} onClose={() => setParams((p) => { p.delete('task'); return p })} />}
    </div>
  )
}

/** The log of a task named in the URL (from the search palette or a row's "task log"). */
function TaskFromUrl({ upid, guests, onClose }) {
  const ok = /^UPID:[A-Za-z0-9-]+:/.test(upid)
  if (!ok) return null
  return <TaskLogByUpid upid={upid} word={wordOf({ type: upid.split(':')[5], id: upid.split(':')[6] }, guests)} onClose={onClose} />
}

function TaskLogByUpid({ upid, word, onClose }) {
  // Put the task in the tray's store (as a cluster task) so the log dialog can show and poll it.
  const [ready, setReady] = useState(false)
  useEffect(() => { seeTask(upid); setReady(true) }, [upid])
  return ready ? <TaskLogDialog upid={upid} word={word} onClose={onClose} /> : null
}
