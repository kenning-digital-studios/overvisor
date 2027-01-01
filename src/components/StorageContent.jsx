// SPDX-License-Identifier: AGPL-3.0-or-later
// Storage content (OPS-01 §4): ISO images, container templates, backups and what can be imported on a storage, as one node sees it.
// Search; delete an ISO or template (its file name typed); upload one (streamed through the API, with progress); have
// the node download one from an https URL (a checksum is required for ISOs); restore a backup to a new VM.
import { CloudDownload, Info, Search, Trash2, Upload } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { ops } from '../data'
import { currentCluster } from '../lib/cluster'
import { formatBytes } from '../lib/format'
import { BATCH_MAX, canImport, hostOf, kindLabel, kindOf, rowName } from '../lib/imports'
import { lacks } from '../lib/may'
import { signinFirst, useAfterSignin } from '../lib/pveSignin'
import { useLocation } from '../lib/router'
import { useMe } from '../lib/session'
import { trackTask } from '../lib/taskStore'
import { formatTimestamp } from '../lib/time'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { useMay } from '../lib/useMay'
import ConfirmDialog from './ConfirmDialog'
import Dialog from './Dialog'
import ImportDetails from './ImportDetails'
import ImportDialog from './ImportDialog'
import ImportManyDialog from './ImportManyDialog'
import { Chip } from './NodeGuests'
import { GatedButton, ReasonButton, SubmitButton, focusFirstProblem, useWriteGate } from './Gated'
import { UnreadBackups } from './PveSignin'
import { RestoreDialog } from './VmOps'
import { btnNeutral, btnPrimary, card, focusRing, input, muted } from './ui'

export const FILE_RE = {
  iso: /^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(iso|img)$/,
  vztmpl: /^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(tar\.gz|tar\.xz|tar\.zst|tgz)$/,
  import: /^(?=.{1,250}$)(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._+=-]*\.(ova|qcow2|raw|vmdk)$/,
}
const FILE_TEXT = {
  iso: { what: 'ISO image (.iso, .img)', ends: '.iso or .img', accept: '.iso,.img' },
  vztmpl: { what: 'Container template (.tar.gz, .tar.xz, .tar.zst)', ends: '.tar.gz, .tar.xz, .tar.zst or .tgz', accept: '.tar.gz,.tar.xz,.tar.zst,.tgz' },
  import: { what: 'OVA or disk image (.ova, .qcow2, .raw, .vmdk)', ends: '.ova, .qcow2, .raw or .vmdk', accept: '.ova,.qcow2,.raw,.vmdk' },
}
/** Why a file name is not acceptable (null when fine). A download's name is in the id of its task, which Proxmox keeps short. */
export function nameProblem(kind, name, download = false) {
  if (!FILE_RE[kind].test(name)) return `Letters, digits, . _ + ${kind === 'import' ? '= ' : ''}-, ending in ${FILE_TEXT[kind].ends}.`
  if (download && kind === 'import' && !/^[A-Za-z0-9._-]{1,64}$/.test(name)) return 'For a download: at most 64 letters, digits, . _ -. It can be another name than in the URL.'
  return null
}
export const CHECKSUM_LEN = { md5: 32, sha1: 40, sha224: 56, sha256: 64, sha384: 96, sha512: 128 }
const KINDS = [{ id: 'iso', label: 'ISO images' }, { id: 'vztmpl', label: 'Container templates' }, { id: 'backup', label: 'Backups' }, { id: 'import', label: 'Import' }]
const nameOf = (volid) => String(volid).replace(/^[^:]+:(iso|vztmpl|backup|import)\//, '')

/** Why a checksum is not acceptable (null when fine). Required for an ISO, and for a download of a file to import. */
export function checksumProblem(kind, algorithm, value, required) {
  if (!value) return required ? `${kind === 'import' ? 'A download' : 'An ISO'} needs its checksum (from the download page), so a corrupt or swapped file is caught` : null
  if (!/^[0-9a-fA-F]+$/.test(value)) return 'The checksum is hexadecimal (0-9, a-f)'
  if (value.length !== CHECKSUM_LEN[algorithm]) return `A ${algorithm} checksum has ${CHECKSUM_LEN[algorithm]} hex digits, not ${value.length}`
  return null
}

/** Why a URL is not acceptable for download-url (the API checks again, more strictly). */
export function urlProblem(url) {
  let u
  try { u = new URL(url) } catch { return 'Not a URL' }
  if (u.protocol !== 'https:') return 'https only: Proxmox would fetch a plain http file without any integrity check'
  if (u.username || u.password) return 'No user name or password in the URL'
  if (/[\s"<>\\^`{|}]/.test(url)) return 'The URL has characters that need encoding'
  return null
}

/** The ESXi host behind the storage: its address, whether it answers (it does when it gave its list), and what is not checked. */
function HostLine({ host, list }) {
  const failed = (list.own && list.error) || list.refreshError
  const [tone, text] = failed ? (failed.status === 502 ? ['red', 'Does not answer'] : ['neutral', 'Not known']) : list.own && list.data ? ['green', 'Answers'] : ['neutral', 'Asking…']
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm" data-testid="esxi-host">
      <span>ESXi host <span className="break-all font-mono">{host.server || 'without an address'}</span></span>
      <Chip tone={tone} testid="esxi-state">{text}</Chip>
      {host.unchecked && <Chip tone="amber" testid="esxi-certificate">Certificate not checked</Chip>}
    </p>
  )
}

const takes = (s, kind) => String(s?.content ?? '').split(',').includes(kind)

/** `tab`: the kind in the page's address; `onTab` writes it there. `at`: the storage and node that the address names, '' for none. */
export default function StorageContent({ fleet, initialQuery = '', at: address = { storage: '', node: '' }, tab = null, onTab }) {
  const holders = useMemo(() => fleet.storageConfig.filter((s) => !s.disable && /(^|,)(iso|vztmpl|backup|import)(,|$)/.test(String(s.content ?? ''))), [fleet.storageConfig])
  const at = { ...address, node: fleet.nodes.some((n) => n.node === address.node) ? address.node : '' } // one that is gone names nothing
  // the node that the address names also when it is offline: its contents cannot be read then, which is said, rather than another's shown
  const online = fleet.nodes.filter((n) => n.status === 'online' || n.node === at.node).map((n) => n.node)
  const first = () => {
    const there = holders.filter((s) => !at.node || nodesFor(s).includes(at.node))
    return (there.find((s) => s.storage === at.storage) ?? there.find((s) => tab && takes(s, tab)) ?? there.find((s) => String(s.content).includes('iso')) ?? there[0] ?? holders[0])?.storage ?? ''
  }
  const nodesFor = (s) => (s?.nodes ? String(s.nodes).split(',').filter((n) => online.includes(n)) : online)
  const nodeOf = (s) => (nodesFor(s).includes(at.node) ? at.node : nodesFor(s)[0] ?? '')
  const [storage, setStorage] = useState(first)
  const st = holders.find((s) => s.storage === storage)
  const [node, setNode] = useState(() => nodeOf(st))
  const kindsHere = KINDS.filter((k) => takes(st, k.id))
  const [kind, setKind] = useState(() => (KINDS.some((k) => k.id === tab) ? tab : 'iso'))
  const [ticked, setTicked] = useState(() => new Set())  // the VMs of an ESXi host to import together, by volid
  const [q, setQ] = useState(initialQuery)
  const [dialog, setDialog] = useState(null)
  const gate = useWriteGate()
  const may = useMay(gate.allowed && storage ? `storage/${storage}` : null)
  const addWhy = lacks(may, 'storage', 'upload'), deleteWhy = lacks(may, 'storage', 'delete')
  useEffect(() => {
    if (!at.node && !at.storage) return
    const s = first()
    setStorage(s)
    setNode(nodeOf(holders.find((x) => x.storage === s)))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [at.storage, at.node])
  useEffect(() => { if (!nodesFor(st).includes(node)) setNode(nodeOf(st)) /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [storage])
  useEffect(() => { if (kindsHere.length && !kindsHere.some((k) => k.id === kind)) setKind(kindsHere[0].id) /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [storage])
  useEffect(() => setQ(initialQuery), [initialQuery])
  const list = useAsync(() => (storage && node && kindsHere.some((k) => k.id === kind) ? ops.content(node, storage, kind) : Promise.resolve([])), [node, storage, kind])
  const section = useRef(null)
  const { key: visit, hash } = useLocation()
  useEffect(() => { if (hash === '#storage-content') section.current?.scrollIntoView({ block: 'start' }) }, [visit, hash])
  // The address asks for the Import tab (New → Import VM, a reload) and names no node or storage: the first storage that has something to import, else the first that takes it.
  const asked = useRef(null)  // the look for that storage; null once somebody chose one
  const firstVisit = useRef(visit)
  useEffect(() => {
    if (tab !== 'import' || at.node || at.storage || (hash !== '#storage-content' && visit !== firstVisit.current)) return undefined
    const all = holders.filter((s) => takes(s, 'import'))
    if (!all.length) return undefined
    const look = {}
    asked.current = look
    setKind('import')
    if (!takes(st, 'import')) setStorage(all[0].storage)
    const places = all.flatMap((s) => (Number(s.shared) || s.type === 'esxi' ? nodesFor(s).slice(0, 1) : nodesFor(s)).map((n) => ({ storage: s.storage, node: n })))
    const lists = places.map((p) => ops.content(p.node, p.storage, 'import').catch(() => []))
    ;(async () => {
      for (const [i, p] of places.entries()) {
        const rows = await lists[i]
        if (asked.current !== look) return
        if (rows?.length) { setStorage(p.storage); setNode(p.node); return }
      }
    })()
    return () => { if (asked.current === look) asked.current = null }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, visit])
  const choose = (set) => (value) => { asked.current = null; set(value) }
  const needle = q.trim().toLowerCase()
  // the rows of the kind before are not shown under this one
  const rows = ((list.own && list.data) || []).filter((r) => !needle || String(r.volid).toLowerCase().includes(needle) || String(r.notes ?? '').toLowerCase().includes(needle))
  const unread = kind === 'backup' && list.own ? list.data?.unread : null
  const files = kind === 'iso' || kind === 'vztmpl'
  const importing = kind === 'import'
  const wide = importing ? 'hidden sm:table-cell' : ''  // on a phone these are below the name
  const host = importing ? hostOf(st) : null
  const ticks = !!host && gate.allowed
  const chosen = ticks ? ((list.own && list.data) || []).filter((r) => ticked.has(r.volid)) : []
  const pickable = ticks ? rows.filter(canImport) : []
  const tick = (some, on) => setTicked((t) => { const next = new Set(t); for (const r of some) { if (on) next.add(r.volid); else next.delete(r.volid) } return next })
  if (!holders.length) return null
  return (
    <section ref={section} id="storage-content" aria-labelledby="content-h" className={`scroll-mt-24 space-y-3 p-5 ${card}`} data-testid="storage-content">
      <div className="flex flex-wrap items-end gap-3">
        <h2 id="content-h" className="mr-auto text-lg font-semibold">Content</h2>
        <label className="space-y-1 text-sm"><span className="block">Storage</span>
          <select value={storage} onChange={(e) => choose(setStorage)(e.target.value)} className={input} data-testid="content-storage">
            {holders.map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({s.type})</option>)}
          </select></label>
        <label className="space-y-1 text-sm"><span className="block">Seen from</span>
          <select value={node} onChange={(e) => choose(setNode)(e.target.value)} className={input} data-testid="content-node">
            {nodesFor(st).map((n) => <option key={n} value={n}>{n}</option>)}
          </select></label>
        <label className="space-y-1 text-sm"><span className="block">Search</span>
          <span className="relative block"><Search aria-hidden="true" className={`pointer-events-none absolute left-2 top-2 h-4 w-4 ${muted}`} />
            <input value={q} onChange={(e) => setQ(e.target.value)} className={`w-56 pl-8 ${input}`} placeholder="ubuntu, virtio" data-testid="content-search" /></span></label>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <div role="tablist" aria-label="Content type" className="inline-flex rounded-lg bg-slate-200 p-0.5 dark:bg-well dark:ring-1 dark:ring-white/10">
          {kindsHere.map((k) => (
            <button key={k.id} type="button" role="tab" aria-selected={kind === k.id} onClick={() => { choose(setKind)(k.id); onTab?.(k.id) }} data-testid={`content-kind-${k.id}`}
              className={`rounded-md px-3 py-1 text-sm font-medium ${kind === k.id ? 'bg-cobalt text-white shadow' : 'text-slate-700 dark:text-slate-300'}`}>{k.label}</button>
          ))}
        </div>
        {(files || (importing && gate.allowed && !host)) && (
          <span className="ml-auto flex gap-2">
            <GatedButton className={btnPrimary} testid="content-upload" reason={addWhy} reasonAt={gate.allowed ? 'content-add-why' : 'content-gate'} onClick={() => setDialog({ kind: 'upload' })} label="Upload"><Upload aria-hidden="true" className="h-4 w-4" />Upload</GatedButton>
            <GatedButton className={btnNeutral} testid="content-download" reason={addWhy} reasonAt={gate.allowed ? 'content-add-why' : 'content-gate'} onClick={() => setDialog({ kind: 'download' })} label="Download from URL"
              tip={`The node downloads the file itself (https, with a checksum${kind === 'vztmpl' ? '' : ', which is required'}).`}><CloudDownload aria-hidden="true" className="h-4 w-4" />From URL</GatedButton>
          </span>
        )}
      </div>
      {host && (
        <div className="flex flex-wrap items-start justify-between gap-2">
          <HostLine host={host} list={list} />
          {ticks && rows.length > 0 && (
            <ReasonButton className={btnPrimary} testid="import-many-open" live reason={!chosen.length ? 'Tick the VMs first' : chosen.length > BATCH_MAX ? `At most ${BATCH_MAX} at once` : null} onClick={() => setDialog({ kind: 'many', rows: chosen })}>
              {`Import ${chosen.length ? `${chosen.length} ` : ''}${chosen.length === 1 ? 'VM' : 'VMs'}`}
            </ReasonButton>
          )}
        </div>
      )}
      {/* UI-03: one visible note for every row's buttons (each points at it), not a reason per row */}
      {!gate.allowed && <p id="content-gate" className={`text-sm ${muted}`} data-testid="content-gate">You can look, not change: {gate.reason}.</p>}
      {(files || (importing && !host)) && addWhy && <p id="content-add-why" className={`text-sm ${muted}`} data-testid="content-add-why">Upload, From URL: {addWhy}</p>}
      {(files || (importing && !host)) && deleteWhy && <p id="content-delete-why" className={`text-sm ${muted}`} data-testid="content-delete-why">Delete: {deleteWhy}</p>}
      {list.error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{String(list.error.message ?? list.error)}</p>}
      <UnreadBackups unread={unread} cid={currentCluster()} />
      <div className="relative overflow-x-auto" data-scroll-region="x">
        <table className="w-full text-left text-sm" data-testid="content-table">
          <thead className={`text-xs uppercase ${muted}`}><tr>{ticks && (
              <th className="w-8 pr-2"><input type="checkbox" aria-label="Tick all VMs shown" checked={pickable.length > 0 && pickable.every((r) => ticked.has(r.volid))} disabled={!pickable.length} onChange={(e) => tick(pickable, e.target.checked)} className={`block h-4 w-4 accent-cobalt ${focusRing}`} data-testid="import-tick-all" /></th>
            )}<th className="py-1 pr-3">Name</th>{importing && <th className={`pr-3 ${wide}`}>Kind</th>}<th className={`pr-3 ${wide}`}>Size</th><th className={`pr-3 ${wide}`}>Date</th>{kind === 'backup' && <th className="pr-3">Notes</th>}<th /></tr></thead>
          <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
            {rows.map((r) => (
              <tr key={r.volid} data-testid="content-row" data-volid={r.volid}>
                {ticks && <td className="pr-2">{canImport(r) && <input type="checkbox" aria-label={`Tick ${rowName(r)}`} checked={ticked.has(r.volid)} onChange={(e) => tick([r], e.target.checked)} className={`block h-4 w-4 accent-cobalt ${focusRing}`} data-testid="import-tick" />}</td>}
                <td className="break-all py-1.5 pr-3 font-mono text-xs">{importing ? rowName(r) : nameOf(r.volid)}
                  {importing && <span className={`block break-normal font-sans sm:hidden ${muted}`}>{[kindLabel(kindOf(r)), r.size ? formatBytes(r.size) : null, r.ctime ? formatTimestamp(r.ctime) : null].filter(Boolean).map((x, i) => <span key={x}>{i ? ' · ' : ''}<span className="whitespace-nowrap">{x}</span></span>)}</span>}
                  {/* UI-02b: the same snapshot through the other storages of this backup location */}
                  {kind === 'backup' && (r.storages?.length > 1 || r.encrypted != null) && (
                    <span className={`block font-sans ${muted}`} data-testid="content-location">
                      {[r.encrypted ? 'encrypted' : 'not encrypted', r.storages?.length > 1 ? `same backup via ${r.storages.filter((x) => x !== r.storage).join(', ')}` : null].filter(Boolean).join(' · ')}
                    </span>
                  )}
                </td>
                {importing && <td className={`whitespace-nowrap pr-3 ${wide}`}>{kindLabel(kindOf(r))}</td>}
                <td className={`whitespace-nowrap pr-3 font-mono tabular-nums ${wide}`}>{r.size ? formatBytes(r.size) : '—'}</td>
                <td className={`whitespace-nowrap pr-3 ${wide}`}>{r.ctime ? formatTimestamp(r.ctime) : '—'}</td>
                {kind === 'backup' && <td className="max-w-[16rem] truncate pr-3">{r.notes ?? ''}</td>}
                <td className="whitespace-nowrap text-right">
                  {importing ? (
                    <span className="inline-flex gap-1.5">
                    <button type="button" className={`${btnNeutral} max-sm:!px-2`} aria-label={`Details of ${rowName(r)}`} onClick={() => setDialog({ kind: 'details', row: r })} data-testid="import-open"><Info aria-hidden="true" className="h-4 w-4" /><span className="hidden sm:inline">Details</span></button>
                    {/* who may not write sees no button here that changes anything */}
                    {gate.allowed && canImport(r) && (
                      <>
                        <button type="button" className={`${btnNeutral} max-sm:!px-2`} aria-label={`Import ${rowName(r)}`} onClick={() => setDialog({ kind: 'import', row: r })} data-testid="import-start">Import</button>
                        {/* a VM on an ESXi host is not Overvisor's to delete */}
                        {!host && <ReasonButton className={`${btnNeutral} !px-2`} label={`Delete ${rowName(r)}`} reason={deleteWhy} reasonAt="content-delete-why" onClick={() => setDialog({ kind: 'delete', row: r })} testid="content-delete"><Trash2 aria-hidden="true" className="h-4 w-4" /></ReasonButton>}
                      </>
                    )}
                    </span>
                  ) : files ? (
                    <GatedButton className={`${btnNeutral} px-2`} testid="content-delete" reason={deleteWhy} reasonAt={gate.allowed ? 'content-delete-why' : 'content-gate'} onClick={() => setDialog({ kind: 'delete', row: r })} label={`Delete ${nameOf(r.volid)}`}><Trash2 aria-hidden="true" className="h-4 w-4" /></GatedButton>
                  ) : (
                    <GatedButton className={btnNeutral} testid="content-restore" reasonAt={gate.allowed ? null : 'content-gate'}
                      onClick={() => setDialog({ kind: 'restore', row: r })} label={`Restore ${nameOf(r.volid)}`}>Restore</GatedButton>
                  )}
                </td>
              </tr>
            ))}
            {!list.loading && rows.length === 0 && !list.error && <tr><td colSpan={6} className={`py-4 text-center ${muted}`}>{needle ? `Nothing matches “${q}”.` : unread ? 'Not known.' : 'Empty.'}</td></tr>}
          </tbody>
        </table>
      </div>
      {list.loading && !(list.own && list.data) && <p className={`text-sm ${muted}`} role="status">Loading…</p>}
      {importing && <ImportDetails node={node} storage={storage} row={dialog?.kind === 'details' ? dialog.row : null} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'import' && <ImportDialog fleet={fleet} node={node} storage={storage} row={dialog.row} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'many' && <ImportManyDialog fleet={fleet} node={node} storage={storage} rows={dialog.rows} onStarted={() => setTicked(new Set())} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'delete' && <DeleteContent node={node} storage={storage} row={dialog.row} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'upload' && <UploadDialog node={node} storage={storage} kind={kind} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'download' && <DownloadDialog node={node} storage={storage} kind={kind} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'restore' && (() => {
        const vmid = Number(/(?:backup\/(?:vm|ct)\/|vzdump-(?:qemu|lxc)-)(\d+)/.exec(dialog.row.volid)?.[1])
        const g = fleet.guests.find((x) => x.vmid === vmid)
        return <RestoreDialog backup={{ ...dialog.row, node }} vm={g ? { vmid: g.vmid, name: g.name, node: g.node, status: g.status, kind: g.type === 'lxc' ? 'ct' : 'vm' } : null} fleet={fleet} onClose={() => setDialog(null)} />
      })()}
    </section>
  )
}

function DeleteContent({ node, storage, row, onClose }) {
  const { me } = useMe()
  const name = nameOf(row.volid)
  const importFile = /^[^:]+:import\//.test(row.volid)
  return (
    <ConfirmDialog title={`Delete ${name}?`} confirmName={name} confirmLabel="Delete file" testid="content-delete-dialog"
      summary={<p>Removes {row.volid} ({row.size ? formatBytes(row.size) : 'unknown size'}) from {storage}.{importFile ? ' VMs that were imported from it stay as they are.' : ' VMs that still have it in a CD drive fail to start until it is removed there.'}</p>}
      onConfirm={async () => {
        const r = await ops.deleteContent(node, storage, { volume: row.volid, confirm: name })
        trackTask(r, { label: `Delete ${name}`, target: `${storage} on ${node}`, by: me?.user ?? null })
      }} onClose={onClose} />
  )
}

function ChecksumFields({ algorithm, setAlgorithm, value, setValue, required }) {
  return (
    <div className="flex flex-wrap gap-2">
      <label className="space-y-1"><span className="block">Algorithm</span>
        <select value={algorithm} onChange={(e) => setAlgorithm(e.target.value)} className={input} data-testid="checksum-algorithm">
          {Object.keys(CHECKSUM_LEN).map((a) => <option key={a} value={a}>{a}</option>)}
        </select></label>
      <label className="min-w-0 flex-1 space-y-1"><span className="block">Checksum{required ? '' : ' (optional)'}</span>
        <input value={value} onChange={(e) => setValue(e.target.value.trim())} spellCheck={false} className={`w-full font-mono text-xs ${input}`} data-testid="checksum-value" /></label>
    </div>
  )
}

function UploadDialog({ node, storage, kind, onClose }) {
  const { me } = useMe()
  const fileRef = useRef(null)
  const [file, setFile] = useState(null)
  const [filename, setFilename] = useState('')
  const [algorithm, setAlgorithm] = useState('sha256')
  const [checksum, setChecksum] = useState('')
  const [progress, setProgress] = useState(null)
  const [error, setError] = useState(null)
  const abort = useRef(null)
  useAfterSignin(error, () => setError(null))
  const nameBad = filename ? nameProblem(kind, filename) : null
  const sumBad = checksumProblem(kind, algorithm, checksum, false)
  const ok = file && filename && !nameBad && !sumBad && progress == null
  // UI-03: why Upload cannot run yet, shown at the button; a click goes to the field to fix.
  const why = progress != null ? null : !file ? 'Choose a file first.' : !filename ? 'Name the file first.' : nameBad ? 'Fix the file name first.' : sumBad ? 'Fix the checksum first.' : null
  const showProblem = () => focusFirstProblem({ fallback: !file ? fileRef.current : document.querySelector(`[data-testid=${!filename || nameBad ? 'upload-filename' : 'checksum-value'}]`) })
  const start = async (e) => {
    e.preventDefault()
    if (!ok) return
    setError(null)
    const { signal } = abort.current = new AbortController()
    setProgress(0)
    try {
      await signinFirst(currentCluster())
      if (signal.aborted) return
      const r = await ops.upload(node, storage, { file, content: kind, filename, ...(checksum ? { checksum, checksum_algorithm: algorithm } : {}) },
        { onProgress: (sent, total) => setProgress(total ? sent / total : 0), signal })
      trackTask(r, { label: `Upload ${filename}`, target: `${storage} on ${node}`, by: me?.user ?? null })
      toast({ tone: 'info', title: `Uploaded ${filename}`, body: 'Proxmox is moving it into place: follow it in Tasks.' })
      onClose()
    } catch (err) {
      setError(err)
      setProgress(null)
    }
  }
  return (
    <Dialog open onClose={() => { abort.current?.abort(); onClose() }} title={`Upload to ${storage}`} labelledBy="upload-t"
      footer={(
        <>
          <button type="button" className={btnNeutral} onClick={() => { abort.current?.abort(); onClose() }}>{progress != null ? 'Cancel upload' : 'Cancel'}</button>
          <SubmitButton form="upload-form" className={`${btnPrimary} disabled:opacity-50`} reason={why} onBlocked={showProblem} disabled={progress != null} busy={progress != null} testid="upload-start">Upload</SubmitButton>
        </>
      )}>
      <form id="upload-form" onSubmit={start} className="space-y-4 text-sm" data-testid="upload-dialog">
        <label className="block space-y-1"><span className="block">{FILE_TEXT[kind].what}</span>
          <input ref={fileRef} type="file" accept={FILE_TEXT[kind].accept} data-testid="upload-file"
            onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f) setFilename(f.name) }} className="block w-full text-sm" /></label>
        <label className="block space-y-1"><span className="block">Save as</span>
          <input value={filename} onChange={(e) => setFilename(e.target.value)} className={`w-full font-mono ${input}`} data-testid="upload-filename" aria-invalid={!!nameBad} />
          {nameBad && <span className="block text-xs text-rose-700 dark:text-rose-300">{nameBad}</span>}
        </label>
        {kind === 'import' && <p className={muted} data-testid="upload-limit">Up to 16 GiB; {node} needs twice the file's size free while it uploads. A larger file: From URL, or scp into the import folder of {storage}.</p>}
        {file && kind === 'import' && <p className={muted}>{formatBytes(file.size)}</p>}
        {file && kind !== 'import' && <p className={muted}>{formatBytes(file.size)} · up to 16 GiB. The browser sends it to overvisor-api, which streams it on to {node}.</p>}
        <ChecksumFields algorithm={algorithm} setAlgorithm={setAlgorithm} value={checksum} setValue={setChecksum} required={false} />
        {checksum && sumBad && <p className="text-xs text-rose-700 dark:text-rose-300">{sumBad}</p>}
        {progress != null && (
          <div className="space-y-1" data-testid="upload-progress">
            <div role="progressbar" aria-valuenow={Math.round(progress * 100)} aria-valuemin={0} aria-valuemax={100} aria-label="Upload progress" className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-white/10">
              <div className="h-full bg-cobalt dark:bg-cobalt-soft" style={{ width: `${Math.round(progress * 100)}%` }} />
            </div>
            <p className={`text-xs ${muted}`}>{Math.round(progress * 100)}%{progress >= 1 ? ': waiting for Proxmox' : ''}</p>
          </div>
        )}
        {error && <p role="alert" className="text-rose-700 dark:text-rose-300" data-testid="upload-error">{String(error.message ?? error)}</p>}
      </form>
    </Dialog>
  )
}

function DownloadDialog({ node, storage, kind, onClose }) {
  const { me } = useMe()
  const [url, setUrl] = useState('')
  const [filename, setFilename] = useState('')
  const [algorithm, setAlgorithm] = useState('sha256')
  const [checksum, setChecksum] = useState('')
  const [touched, setTouched] = useState(false)
  const [autoName, setAutoName] = useState(true) // the name follows the URL until it is edited by hand
  const needsSum = kind !== 'vztmpl'
  const uBad = url ? urlProblem(url) : null
  const nameBad = filename ? nameProblem(kind, filename, true) : null
  const sumBad = checksumProblem(kind, algorithm, checksum, needsSum)
  const ok = url && filename && !uBad && !nameBad && !sumBad
  return (
    <ConfirmDialog title={`Download to ${storage}`} danger={false} confirmLabel="Download" testid="download-dialog"
      summary={<p>{node} fetches the file itself and stores it on {storage}. It must be https{needsSum ? ' with its checksum' : ''}; addresses on the local network are refused.</p>}
      onConfirm={async () => {
        setTouched(true)
        if (!ok) throw new Error(uBad ?? nameBad ?? sumBad ?? 'Fill in the URL and the file name')
        const r = await ops.downloadUrl(node, storage, { url, filename, content: kind, ...(checksum ? { checksum, checksum_algorithm: algorithm } : {}) })
        trackTask(r, { label: `Download ${filename}`, target: `${storage} on ${node}`, by: me?.user ?? null })
      }} onClose={onClose}>
      <label className="block space-y-1"><span>URL</span>
        <input value={url} onChange={(e) => { setUrl(e.target.value.trim()); if (autoName) { try { setFilename(decodeURIComponent(new URL(e.target.value).pathname.split('/').pop() ?? '')) } catch { /* not yet a URL */ } } }}
          placeholder={kind === 'import' ? 'https://files.example.org/app.ova' : 'https://releases.ubuntu.com/…/ubuntu-26.04-live-server-amd64.iso'} className={`w-full font-mono text-xs ${input}`} data-testid="download-url" />
        {(touched || url) && uBad && <span className="block text-xs text-rose-700 dark:text-rose-300">{uBad}</span>}</label>
      <label className="block space-y-1"><span>Save as</span>
        <input value={filename} onChange={(e) => { setFilename(e.target.value); setAutoName(false) }} className={`w-full font-mono ${input}`} data-testid="download-filename" />
        {nameBad && <span className="block text-xs text-rose-700 dark:text-rose-300">{nameBad}</span>}</label>
      <ChecksumFields algorithm={algorithm} setAlgorithm={setAlgorithm} value={checksum} setValue={setChecksum} required={needsSum} />
      {(touched || checksum) && sumBad && <p className="text-xs text-rose-700 dark:text-rose-300" data-testid="download-checksum-error">{sumBad}</p>}
    </ConfirmDialog>
  )
}
