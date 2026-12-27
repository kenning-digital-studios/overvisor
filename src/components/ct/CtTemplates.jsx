// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 4: the template of a new container: those on the storages, and Proxmox's list to download one from. Two tables, one choice.
import { CloudDownload, Search } from 'lucide-react'
import { useEffect, useState } from 'react'
import { ops } from '../../data'
import { formatBytes } from '../../lib/format'
import { applianceAt, searchAppliances } from '../../lib/newCt'
import { trackTask, useTaskState } from '../../lib/taskStore'
import { formatTimestamp } from '../../lib/time'
import { useAsync } from '../../lib/useAsync'
import { useMe } from '../../lib/session'
import { GatedButton, useWriteGate } from '../Gated'
import { Chip } from '../NodeGuests'
import { btnNeutral, focusRing, input, muted } from '../ui'

const bad = 'text-sm text-rose-800 dark:text-rose-300'
const th = 'whitespace-nowrap py-1.5 pr-3 font-medium'
const td = 'py-1.5 pr-3 align-top'
/** How long to wait between two reads of the storages while a downloaded file is not in their lists yet. */
const READ_AGAIN_MS = 4000
/** How long to go on with that. After it the file is not expected any more: deleted meanwhile, or the storage cannot be read. */
const LIST_WITHIN_MS = 60_000
const keyOf = (storage, node, template) => `${storage} on ${node}: ${template}`

/**
 * @param {{ templates: { data?: { list: any[], unread: string[] }, loading: boolean, error: any, again: () => void }, storages: Array<{ storage: string, shared: boolean, nodes: string[] }>,
 *   value: string, onChange: (volid: string) => void, node: string }} p `node`: the chosen one, or 'auto'
 */
export default function CtTemplates({ templates, storages, value, onChange, node }) {
  const [view, setView] = useState('here')
  const list = templates.data?.list ?? []
  // What was chosen and asked for in the download table: kept here, so that a look at the other table does not lose it.
  const [asked, setAsked] = useState({}) // keyOf → { storage, node, template, busy, upid, error, other, exists, until, lost }: `other` and `exists` are the API's sentences of these two refusals
  const [to, setTo] = useState({ node: null, storage: '', q: '' })
  const tasks = useTaskState()
  const listed = (a) => !!applianceAt(a, list, a).here
  const phase = (a) => (a.error ? 'failed' : a.exists ? 'ok' : tasks.byUpid[a.upid]?.phase ?? 'running')
  const keys = (is) => Object.entries(asked).filter(([, a]) => is(a)).map(([k]) => k).join('\n')
  // The file is listed: from here on the list alone says what is there, also when somebody deletes it.
  const over = keys((a) => (a.other || phase(a) !== 'running') && listed(a))
  useEffect(() => {
    if (over) setAsked((m) => Object.fromEntries(Object.entries(m).filter(([k]) => !over.split('\n').includes(k))))
  }, [over])
  // It is downloaded (or somebody else downloads it) and not listed: the API may still have an older list. Read again, with a pause after each answer.
  const waiting = keys((a) => !a.lost && (a.other || ['ok', 'warnings'].includes(phase(a))) && !listed(a))
  // Somebody else's download that the task list shows running: its minute has not begun.
  const running = keys((a) => a.other && Object.values(tasks.byUpid).some((t) => t.phase === 'running' && t.type === 'download' && t.node === a.node && t.id === a.template))
  const { loading, again } = templates
  useEffect(() => {
    if (!waiting || loading) return undefined
    const t = setInterval(() => {
      const now = Date.now()
      const next = {}
      let read = false
      for (const k of waiting.split('\n')) {
        const a = asked[k]
        if (document.hidden || running.split('\n').includes(k)) next[k] = { ...a, until: null } // a tab that is looked at again gets a whole minute
        else if (!a.until || now < a.until) next[k] = { ...a, until: a.until ?? now + LIST_WITHIN_MS }
        else if (a.other) { next[k] = null; continue } // it failed, or went to another storage: the lists say what is there
        else { next[k] = { ...a, lost: true }; continue }
        read = true
      }
      // only what is still as it was looked at: a click may have come in between
      setAsked((m) => Object.fromEntries(Object.entries(m).map(([k, a]) => [k, k in next && a === asked[k] ? next[k] : a]).filter(([, a]) => a)))
      if (read && !document.hidden) again()
    }, READ_AGAIN_MS)
    return () => clearInterval(t)
  }, [waiting, running, asked, loading, again])
  if (!storages.length) return <p className={bad} data-testid="ct-no-storage">No storage takes container templates. In Proxmox: Datacenter, Storage, edit one and add the content Container template.</p>
  return (
    <div className="space-y-3">
      <div role="tablist" aria-label="Templates" className="inline-flex rounded-lg bg-slate-200 p-0.5 dark:bg-well dark:ring-1 dark:ring-white/10">
        {[['here', `On the storages${templates.data ? ` (${list.length})` : ''}`], ['download', 'Download']].map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={view === id} onClick={() => setView(id)} data-testid={`ct-templates-${id}`}
            className={`rounded-md px-3 py-1 text-sm font-medium ${focusRing} ${view === id ? 'bg-cobalt text-white shadow' : 'text-slate-700 dark:text-slate-300'}`}>{label}</button>
        ))}
      </div>
      {templates.data?.unread.length > 0 && <p role="alert" className={bad} data-testid="ct-templates-unread">Not read: {templates.data.unread.join(', ')}.</p>}
      {view === 'here' ? <Here templates={templates} value={value} onChange={onChange} /> : <Appliances templates={list} storages={storages} node={node} tasks={tasks} asked={asked} setAsked={setAsked} again={again} to={to} setTo={setTo} onUse={(v) => { onChange(v); setView('here') }} />}
    </div>
  )
}

function Here({ templates, value, onChange }) {
  const list = templates.data?.list ?? []
  if (templates.error) return <p role="alert" className={bad}>{String(templates.error.message ?? templates.error)}</p>
  if (!templates.data) return <p className={`text-sm ${muted}`} role="status">Reading the storages…</p>
  if (!list.length && templates.data.unread.length) return null // what is there is not known; the line above says so
  if (!list.length) return <p className={`text-sm ${muted}`} data-testid="ct-templates-none">No container template yet: open Download.</p>
  return (
    <div className="relative max-h-72 overflow-auto rounded-lg ring-1 ring-slate-200 dark:ring-white/10" data-scroll-region="both">
      <table className="w-full text-left text-sm" data-testid="ct-template-table">
        <thead className={`text-xs ${muted}`}><tr><th className={`pl-3 ${th}`}>Name</th><th className={th}>Storage</th><th className={th}>Nodes</th><th className={`text-right ${th}`}>Size</th><th className={th}>Date</th></tr></thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {list.map((t) => (
            <tr key={t.volid} data-testid="ct-template" data-volid={t.volid} className={value === t.volid ? 'bg-cobalt-tint dark:bg-cobalt-soft/10' : ''}>
              <td className={`pl-3 ${td}`}><label className="flex cursor-pointer items-start gap-2"><input type="radio" name="ct-template" checked={value === t.volid} onChange={() => onChange(t.volid)} className="mt-0.5 h-4 w-4 shrink-0" /><span className="break-all">{t.name}</span></label></td>
              <td className={`font-mono ${td}`}>{t.storage}</td>
              <td className={td}>{t.shared ? 'All (shared)' : <span className="font-mono">{t.nodes.join(', ')}</span>}</td>
              <td className={`whitespace-nowrap text-right font-mono tabular-nums ${td}`}>{t.size ? formatBytes(t.size) : '—'}</td>
              <td className={`whitespace-nowrap ${td}`}>{t.ctime ? formatTimestamp(t.ctime) : '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Proxmox's list, as the chosen node has it. A download is a task of that node; its row follows it. */
function Appliances({ templates, storages, node, tasks, asked, setAsked, again, to, setTo, onUse }) {
  const gate = useWriteGate()
  const { me } = useMe()
  const nodes = [...new Set(storages.flatMap((s) => s.nodes))].sort()
  const q = to.q
  const set = (patch) => setTo((t) => ({ ...t, ...patch }))
  const on = nodes.includes(to.node) ? to.node : nodes.includes(node) ? node : nodes[0]
  const here = storages.filter((s) => s.nodes.includes(on))
  const storage = here.some((s) => s.storage === to.storage) ? to.storage : here[0].storage
  const list = useAsync(() => ops.appliances(on), [on])
  const rows = list.own && list.data ? searchAppliances(list.data, q) : []
  const download = async (a) => {
    const say = (what) => setAsked((m) => ({ ...m, [keyOf(storage, on, a.template)]: { storage, node: on, template: a.template, ...what } }))
    say({ busy: true })
    try {
      const out = await ops.downloadAppliance(on, storage, a.template)
      trackTask(out, { label: `Download ${a.template}`, target: `${storage} on ${on}`, by: me?.user ?? null })
      say({ upid: out.upid })
    } catch (e) {
      const said = String(e.message ?? e)
      say(e.code === 'busy' ? { other: said } : e.code === 'exists' ? { exists: said } : { error: said })
      if (e.code === 'exists') again()
    }
  }
  const stateOf = (a) => {
    const at = applianceAt(a, templates, { storage, node: on })
    if (at.here) return { chip: <Chip tone="green">Downloaded</Chip>, use: at.here }
    const mine = asked[keyOf(storage, on, a.template)]
    const task = mine?.upid ? tasks.byUpid[mine.upid] : null
    if (mine?.other) return { chip: <Chip>Downloading</Chip>, note: mine.other, busy: true }
    if (mine?.lost) return { chip: <Chip tone="amber">Not listed</Chip>, note: 'Downloaded, but the storage does not list it' }
    if (mine?.busy || (mine?.upid && (!task || task.phase === 'running'))) return { chip: <Chip>Downloading</Chip>, busy: true }
    if (mine?.error || task?.phase === 'failed') return { chip: <Chip tone="red">Failed</Chip>, why: mine.error ?? task.exitstatus }
    if (task || mine?.exists) return { chip: <Chip>Downloaded, reading it</Chip>, note: mine.exists, busy: true }
    return { chip: <Chip>{at.elsewhere ? `On ${at.elsewhere.storage}${at.elsewhere.shared ? '' : ` of ${at.elsewhere.nodes.join(', ')}`}` : 'Not downloaded'}</Chip> }
  }
  return (
    <div className="space-y-2" data-testid="ct-appliances">
      <div className="flex flex-wrap items-end gap-3 text-sm">
        <label className="space-y-1"><span className="block font-medium">Node</span>
          <select value={on} onChange={(e) => set({ node: e.target.value })} className={input} data-testid="appliance-node">{nodes.map((n) => <option key={n} value={n}>{n}</option>)}</select></label>
        <label className="space-y-1"><span className="block font-medium">To storage</span>
          <select value={storage} onChange={(e) => set({ storage: e.target.value })} className={input} data-testid="appliance-storage">{here.map((s) => <option key={s.storage} value={s.storage}>{s.storage}</option>)}</select></label>
        <label className="space-y-1"><span className="block font-medium">Search</span>
          <span className="relative block"><Search aria-hidden="true" className={`pointer-events-none absolute left-2 top-2 h-4 w-4 ${muted}`} />
            <input type="search" value={q} onChange={(e) => set({ q: e.target.value })} placeholder="debian, system" className={`w-56 pl-8 ${input}`} data-testid="appliance-search" /></span></label>
      </div>
      {!gate.allowed && <p id="appliance-gate" className={`text-sm ${muted}`} data-testid="appliance-gate">You can look, not download: {gate.reason}.</p>}
      {list.own && (list.error || list.refreshError) && <p role="alert" className={bad} data-testid="appliance-error">Proxmox&apos;s list on {on} could not be read: {String((list.error ?? list.refreshError).message ?? '')}. <button type="button" className="font-medium underline" onClick={list.again}>Try again</button></p>}
      {!list.own && <p className={`text-sm ${muted}`} role="status">Reading Proxmox&apos;s list…</p>}
      {list.own && list.data && (
        <div className="relative max-h-96 overflow-auto rounded-lg ring-1 ring-slate-200 dark:ring-white/10" data-scroll-region="both">
          <table className="w-full text-left text-sm" data-testid="appliance-table">
            <thead className={`text-xs ${muted}`}><tr><th className={`pl-3 ${th}`}>Name</th><th className={th}>OS</th><th className={th}>Version</th><th className={th}>Section</th><th className={th}>Architecture</th><th className={th}>Status</th><th className={th}><span className="sr-only">Action</span></th></tr></thead>
            <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
              {rows.map((a) => {
                const s = stateOf(a)
                return (
                  <tr key={a.template} data-testid="appliance" data-template={a.template}>
                    <td className={`pl-3 ${td}`}><span className="block font-medium">{a.headline ?? a.template}</span>{a.headline && <span className={`block break-all text-xs ${muted}`}>{a.template}</span>}</td>
                    <td className={td}>{a.os ?? '—'}</td><td className={td}>{a.version ?? '—'}</td><td className={td}>{a.section ?? '—'}</td><td className={td}>{a.architecture ?? '—'}</td>
                    <td className={td} data-testid="appliance-status">{s.chip}{s.why && <span role="alert" className="mt-1 block max-w-[16rem] break-words text-xs text-rose-800 dark:text-rose-300">{s.why}</span>}{s.note && <span role="status" className={`mt-1 block max-w-[16rem] break-words text-xs ${muted}`}>{s.note}</span>}</td>
                    <td className={`text-right ${td}`}>
                      {s.use ? <button type="button" className={btnNeutral} onClick={() => onUse(s.use.volid)} aria-label={`Use ${a.template}`} data-testid="appliance-use">Use</button>
                        : !s.busy && <GatedButton className={btnNeutral} testid="appliance-download" reasonAt={gate.allowed ? null : 'appliance-gate'} label={`Download ${a.template}`} onClick={() => download(a)}><CloudDownload aria-hidden="true" className="h-4 w-4" />Download</GatedButton>}
                    </td>
                  </tr>
                )
              })}
              {!rows.length && <tr><td colSpan={7} className={`px-3 py-3 ${muted}`}>{q ? `Nothing matches “${q}”.` : 'Proxmox offers no template.'}</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
