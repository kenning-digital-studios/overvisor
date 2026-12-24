// SPDX-License-Identifier: AGPL-3.0-or-later
// Storage content (OPS-01 §4): ISO images, container templates and backups on a storage, as one node sees it.
// Search; delete an ISO or template (its file name typed); upload one (streamed through the API, with progress); have
// the node download one from an https URL (a checksum is required for ISOs); restore a backup to a new VM.
import { CloudDownload, Search, Trash2, Upload } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { ops } from '../data'
import { formatBytes } from '../lib/format'
import { useMe } from '../lib/session'
import { trackTask } from '../lib/taskStore'
import { formatTimestamp } from '../lib/time'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import ConfirmDialog from './ConfirmDialog'
import Dialog from './Dialog'
import { GatedButton, SubmitButton, focusFirstProblem, useWriteGate } from './Gated'
import { RestoreDialog } from './VmOps'
import { btnNeutral, btnPrimary, card, input, muted } from './ui'

export const FILE_RE = {
  iso: /^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(iso|img)$/,
  vztmpl: /^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(tar\.gz|tar\.xz|tar\.zst|tgz)$/,
}
export const CHECKSUM_LEN = { md5: 32, sha1: 40, sha224: 56, sha256: 64, sha384: 96, sha512: 128 }
const KINDS = [{ id: 'iso', label: 'ISO images' }, { id: 'vztmpl', label: 'Container templates' }, { id: 'backup', label: 'Backups' }]
const nameOf = (volid) => String(volid).replace(/^[^:]+:(iso|vztmpl|backup)\//, '')

/** Why a checksum is not acceptable (null when fine). Required for ISOs. */
export function checksumProblem(kind, algorithm, value, required) {
  if (!value) return required ? 'An ISO needs its checksum (from the download page), so a corrupt or swapped file is caught' : null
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

export default function StorageContent({ fleet, initialQuery = '' }) {
  const holders = useMemo(() => fleet.storageConfig.filter((s) => !s.disable && /(^|,)(iso|vztmpl|backup)(,|$)/.test(String(s.content ?? ''))), [fleet.storageConfig])
  const online = fleet.nodes.filter((n) => n.status === 'online').map((n) => n.node)
  const [storage, setStorage] = useState(() => holders.find((s) => String(s.content).includes('iso'))?.storage ?? holders[0]?.storage ?? '')
  const st = holders.find((s) => s.storage === storage)
  const nodesFor = (s) => (s?.nodes ? String(s.nodes).split(',').filter((n) => online.includes(n)) : online)
  const [node, setNode] = useState(() => nodesFor(st)[0] ?? online[0] ?? '')
  const kindsHere = KINDS.filter((k) => String(st?.content ?? '').split(',').includes(k.id))
  const [kind, setKind] = useState('iso')
  const [q, setQ] = useState(initialQuery)
  const [dialog, setDialog] = useState(null)
  const gate = useWriteGate()
  useEffect(() => { if (!nodesFor(st).includes(node)) setNode(nodesFor(st)[0] ?? '') /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [storage])
  useEffect(() => { if (kindsHere.length && !kindsHere.some((k) => k.id === kind)) setKind(kindsHere[0].id) /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [storage])
  useEffect(() => setQ(initialQuery), [initialQuery])
  const list = useAsync(() => (storage && node && kindsHere.some((k) => k.id === kind) ? ops.content(node, storage, kind) : Promise.resolve([])), [node, storage, kind])
  const needle = q.trim().toLowerCase()
  const rows = (list.data ?? []).filter((r) => !needle || String(r.volid).toLowerCase().includes(needle) || String(r.notes ?? '').toLowerCase().includes(needle))
  const files = kind === 'iso' || kind === 'vztmpl'
  if (!holders.length) return null
  return (
    <section aria-labelledby="content-h" className={`space-y-3 p-5 ${card}`} data-testid="storage-content">
      <div className="flex flex-wrap items-end gap-3">
        <h2 id="content-h" className="mr-auto text-lg font-semibold">Content</h2>
        <label className="space-y-1 text-sm"><span className="block">Storage</span>
          <select value={storage} onChange={(e) => setStorage(e.target.value)} className={input} data-testid="content-storage">
            {holders.map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({s.type})</option>)}
          </select></label>
        <label className="space-y-1 text-sm"><span className="block">Seen from</span>
          <select value={node} onChange={(e) => setNode(e.target.value)} className={input} data-testid="content-node">
            {nodesFor(st).map((n) => <option key={n} value={n}>{n}</option>)}
          </select></label>
        <label className="space-y-1 text-sm"><span className="block">Search</span>
          <span className="relative block"><Search aria-hidden="true" className={`pointer-events-none absolute left-2 top-2 h-4 w-4 ${muted}`} />
            <input value={q} onChange={(e) => setQ(e.target.value)} className={`w-56 pl-8 ${input}`} placeholder="ubuntu, virtio" data-testid="content-search" /></span></label>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <div role="tablist" aria-label="Content type" className="inline-flex rounded-lg bg-slate-200 p-0.5 dark:bg-well dark:ring-1 dark:ring-white/10">
          {kindsHere.map((k) => (
            <button key={k.id} type="button" role="tab" aria-selected={kind === k.id} onClick={() => setKind(k.id)} data-testid={`content-kind-${k.id}`}
              className={`rounded-md px-3 py-1 text-sm font-medium ${kind === k.id ? 'bg-cobalt text-white shadow' : 'text-slate-700 dark:text-slate-300'}`}>{k.label}</button>
          ))}
        </div>
        {files && (
          <span className="ml-auto flex gap-2">
            <GatedButton className={btnPrimary} testid="content-upload" reasonAt={gate.allowed ? null : 'content-gate'} onClick={() => setDialog({ kind: 'upload' })} label="Upload"><Upload aria-hidden="true" className="h-4 w-4" />Upload</GatedButton>
            <GatedButton className={btnNeutral} testid="content-download" reasonAt={gate.allowed ? null : 'content-gate'} onClick={() => setDialog({ kind: 'download' })} label="Download from URL"
              tip="The node downloads the file itself (https, with a checksum for ISOs)."><CloudDownload aria-hidden="true" className="h-4 w-4" />From URL</GatedButton>
          </span>
        )}
      </div>
      {/* UI-03: one visible note for every row's buttons (each points at it), not a reason per row */}
      {!gate.allowed && <p id="content-gate" className={`text-sm ${muted}`} data-testid="content-gate">You can look, not change: {gate.reason}.</p>}
      {list.error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{String(list.error.message ?? list.error)}</p>}
      <div className="overflow-x-auto" data-scroll-region="x">
        <table className="w-full text-left text-sm" data-testid="content-table">
          <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1 pr-3">Name</th><th className="pr-3">Size</th><th className="pr-3">Date</th>{kind === 'backup' && <th className="pr-3">Notes</th>}<th /></tr></thead>
          <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
            {rows.map((r) => (
              <tr key={r.volid} data-testid="content-row" data-volid={r.volid}>
                <td className="break-all py-1.5 pr-3 font-mono text-xs">{nameOf(r.volid)}
                  {/* UI-02b: the same snapshot through the other storages of this backup location */}
                  {kind === 'backup' && (r.storages?.length > 1 || r.encrypted != null) && (
                    <span className={`block font-sans ${muted}`} data-testid="content-location">
                      {[r.encrypted ? 'encrypted' : 'not encrypted', r.storages?.length > 1 ? `same backup via ${r.storages.filter((x) => x !== r.storage).join(', ')}` : null].filter(Boolean).join(' · ')}
                    </span>
                  )}
                </td>
                <td className="whitespace-nowrap pr-3 font-mono tabular-nums">{r.size ? formatBytes(r.size) : '—'}</td>
                <td className="whitespace-nowrap pr-3">{r.ctime ? formatTimestamp(r.ctime) : '—'}</td>
                {kind === 'backup' && <td className="max-w-[16rem] truncate pr-3">{r.notes ?? ''}</td>}
                <td className="whitespace-nowrap text-right">
                  {files ? (
                    <GatedButton className={`${btnNeutral} px-2`} testid="content-delete" reasonAt={gate.allowed ? null : 'content-gate'} onClick={() => setDialog({ kind: 'delete', row: r })} label={`Delete ${nameOf(r.volid)}`}><Trash2 aria-hidden="true" className="h-4 w-4" /></GatedButton>
                  ) : (
                    <GatedButton className={btnNeutral} testid="content-restore" reasonAt={gate.allowed ? null : 'content-gate'} reason={/vzdump-lxc-|backup\/ct\//.test(r.volid) ? 'container backups are out of scope' : null}
                      onClick={() => setDialog({ kind: 'restore', row: r })} label={`Restore ${nameOf(r.volid)}`}>Restore</GatedButton>
                  )}
                </td>
              </tr>
            ))}
            {!list.loading && rows.length === 0 && <tr><td colSpan={5} className={`py-4 text-center ${muted}`}>{needle ? `Nothing matches “${q}”.` : 'Empty.'}</td></tr>}
          </tbody>
        </table>
      </div>
      {list.loading && !list.data && <p className={`text-sm ${muted}`} role="status">Loading…</p>}
      {dialog?.kind === 'delete' && <DeleteContent node={node} storage={storage} row={dialog.row} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'upload' && <UploadDialog node={node} storage={storage} kind={kind} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'download' && <DownloadDialog node={node} storage={storage} kind={kind} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'restore' && (() => {
        const vmid = Number(/(?:backup\/vm\/|vzdump-qemu-)(\d+)/.exec(dialog.row.volid)?.[1])
        const g = fleet.guests.find((x) => x.vmid === vmid)
        return <RestoreDialog backup={{ ...dialog.row, node }} vm={g ? { vmid: g.vmid, name: g.name, node: g.node, status: g.status } : null} fleet={fleet} onClose={() => setDialog(null)} />
      })()}
    </section>
  )
}

function DeleteContent({ node, storage, row, onClose }) {
  const { me } = useMe()
  const name = nameOf(row.volid)
  return (
    <ConfirmDialog title={`Delete ${name}?`} confirmName={name} confirmLabel="Delete file" testid="content-delete-dialog"
      summary={<p>Removes {row.volid} ({row.size ? formatBytes(row.size) : 'unknown size'}) from {storage}. VMs that still have it in a CD drive fail to start until it is removed there.</p>}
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
  const nameBad = filename && !FILE_RE[kind].test(filename)
  const sumBad = checksumProblem(kind, algorithm, checksum, false)
  const ok = file && filename && !nameBad && !sumBad && progress == null
  // UI-03: why Upload cannot run yet, shown at the button; a click goes to the field to fix.
  const why = progress != null ? null : !file ? 'Choose a file first.' : !filename ? 'Name the file first.' : nameBad ? 'Fix the file name first.' : sumBad ? 'Fix the checksum first.' : null
  const showProblem = () => focusFirstProblem({ fallback: !file ? fileRef.current : document.querySelector(`[data-testid=${!filename || nameBad ? 'upload-filename' : 'checksum-value'}]`) })
  const start = async (e) => {
    e.preventDefault()
    if (!ok) return
    setError(null)
    abort.current = new AbortController()
    setProgress(0)
    try {
      const r = await ops.upload(node, storage, { file, content: kind, filename, ...(checksum ? { checksum, checksum_algorithm: algorithm } : {}) },
        { onProgress: (sent, total) => setProgress(total ? sent / total : 0), signal: abort.current.signal })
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
        <label className="block space-y-1"><span className="block">{kind === 'iso' ? 'ISO image (.iso, .img)' : 'Container template (.tar.gz, .tar.xz, .tar.zst)'}</span>
          <input ref={fileRef} type="file" accept={kind === 'iso' ? '.iso,.img' : '.tar.gz,.tar.xz,.tar.zst,.tgz'} data-testid="upload-file"
            onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f) setFilename(f.name) }} className="block w-full text-sm" /></label>
        <label className="block space-y-1"><span className="block">Save as</span>
          <input value={filename} onChange={(e) => setFilename(e.target.value)} className={`w-full font-mono ${input}`} data-testid="upload-filename" aria-invalid={!!nameBad} />
          {nameBad && <span className="block text-xs text-rose-700 dark:text-rose-300">Letters, digits, . _ + -, ending in {kind === 'iso' ? '.iso or .img' : '.tar.gz, .tar.xz, .tar.zst or .tgz'}.</span>}
        </label>
        {file && <p className={muted}>{formatBytes(file.size)} · up to 16 GiB. The browser sends it to overvisor-api, which streams it on to {node}.</p>}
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
  const uBad = url ? urlProblem(url) : null
  const nameBad = filename && !FILE_RE[kind].test(filename) ? `Letters, digits, . _ + -, ending in ${kind === 'iso' ? '.iso or .img' : '.tar.gz, .tar.xz, .tar.zst or .tgz'}` : null
  const sumBad = checksumProblem(kind, algorithm, checksum, kind === 'iso')
  const ok = url && filename && !uBad && !nameBad && !sumBad
  return (
    <ConfirmDialog title={`Download to ${storage}`} danger={false} confirmLabel="Download" testid="download-dialog"
      summary={<p>{node} fetches the file itself and stores it on {storage}. It must be https{kind === 'iso' ? ' with its checksum' : ''}; addresses on the local network are refused.</p>}
      onConfirm={async () => {
        setTouched(true)
        if (!ok) throw new Error(uBad ?? nameBad ?? sumBad ?? 'Fill in the URL and the file name')
        const r = await ops.downloadUrl(node, storage, { url, filename, content: kind, ...(checksum ? { checksum, checksum_algorithm: algorithm } : {}) })
        trackTask(r, { label: `Download ${filename}`, target: `${storage} on ${node}`, by: me?.user ?? null })
      }} onClose={onClose}>
      <label className="block space-y-1"><span>URL</span>
        <input value={url} onChange={(e) => { setUrl(e.target.value.trim()); if (autoName) { try { setFilename(decodeURIComponent(new URL(e.target.value).pathname.split('/').pop() ?? '')) } catch { /* not yet a URL */ } } }}
          placeholder="https://releases.ubuntu.com/…/ubuntu-26.04-live-server-amd64.iso" className={`w-full font-mono text-xs ${input}`} data-testid="download-url" />
        {(touched || url) && uBad && <span className="block text-xs text-rose-700 dark:text-rose-300">{uBad}</span>}</label>
      <label className="block space-y-1"><span>Save as</span>
        <input value={filename} onChange={(e) => { setFilename(e.target.value); setAutoName(false) }} className={`w-full font-mono ${input}`} data-testid="download-filename" />
        {nameBad && <span className="block text-xs text-rose-700 dark:text-rose-300">{nameBad}</span>}</label>
      <ChecksumFields algorithm={algorithm} setAlgorithm={setAlgorithm} value={checksum} setValue={setChecksum} required={kind === 'iso'} />
      {(touched || checksum) && sumBad && <p className="text-xs text-rose-700 dark:text-rose-300" data-testid="download-checksum-error">{sumBad}</p>}
    </ConfirmDialog>
  )
}
