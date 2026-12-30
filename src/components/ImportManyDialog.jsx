// SPDX-License-Identifier: AGPL-3.0-or-later
// Import several VMs of one ESXi host: one row for each VM, the choices that hold for all, one job. Only names and choices are sent,
// as for a single VM (ImportDialog.jsx).
import { RotateCw } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { ops } from '../data'
import { formatBytes } from '../lib/format'
import { outcomeUnknown } from '../lib/fwforms'
import { batchForm, batchOf, importNodes, newWarnings, readDescription, rowName, safeText, storageOption, withOwn } from '../lib/imports'
import { trackJob } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { onlineNodes, useBridges, useImportTargets } from '../lib/useProv'
import Dialog from './Dialog'
import { SubmitButton, focusFirstProblem, focusProblem, useWriteGate } from './Gated'
import { Chip } from './NodeGuests'
import { Field, NumberInput, Select } from './prov/Form'
import { btnNeutral, btnPrimary, input, muted } from './ui'

const AT_ONCE = 4  // descriptions that are read at the same time: each one asks the ESXi host
const messageOf = (e) => String(e?.message ?? e)
const count = (n) => `${n} ${n === 1 ? 'VM' : 'VMs'}`

/** Each VM with its description, or with the reason why there is none. */
async function describeAll(node, storage, rows) {
  const out = rows.map((r) => ({ volid: r.volid, name: rowName(r), d: null }))
  let next = 0
  const work = async () => {
    while (next < out.length) {
      const v = out[next++]
      try { v.d = readDescription(await ops.importDescription(node, storage, v.volid)) } catch (e) { v.error = safeText(messageOf(e), 400) }
    }
  }
  await Promise.all(Array.from({ length: AT_ONCE }, work))
  return out
}

/** What there is to say about one VM: `notes` are { tone, chip, text, fix }. */
function Notes({ id, notes, className = '' }) {
  return (
    <ul id={id} className={`space-y-1 font-sans text-sm ${className}`}>
      {notes.map((n, i) => (
        <li key={i} className="flex items-start gap-2">
          <Chip tone={n.tone}>{n.chip}</Chip>
          {n.text && <span className="min-w-0 break-words">{n.text}{n.fix && <span className={`block ${muted}`}>{n.fix}</span>}</span>}
        </li>
      ))}
    </ul>
  )
}

export default function ImportManyDialog({ fleet, node: from, storage, rows: picked, onStarted, onClose }) {
  const gate = useWriteGate()
  const [vms] = useState(picked)  // the list behind the dialog may change; what was ticked does not
  const cfg = fleet.storageConfig.find((s) => s.storage === storage)
  const nodes = useMemo(() => importNodes(cfg, onlineNodes(fleet), from), [fleet, cfg, from])
  const [node, setNode] = useState(from)
  const [form, setForm] = useState(batchForm)
  const [busy, setBusy] = useState(false)
  const [refused, setRefused] = useState(null)  // { err, volid }: `volid` when the answer names a VM
  const [unsure, setUnsure] = useState(null)  // sent, and no answer says whether it began: never sent again from here
  const formRef = useRef(null)
  const tableRef = useRef(null)
  const refusedRef = useRef(null)
  const got = useAsync(() => describeAll(node, storage, vms), [node, storage])
  const bridgeList = useBridges([node])
  const { storages, reading: readingStorages } = useImportTargets(fleet, node)
  const bridges = bridgeList.own ? bridgeList.data?.byNode[node]?.map((b) => b.iface) ?? null : null
  const reading = !got.own || got.loading || readingStorages || !bridgeList.own || (bridgeList.loading && !bridgeList.data)
  const known = got.own && got.data ? got.data : null

  const batch = batchOf(known ?? [], form, storage, {
    node, targets: storages.map((s) => s.storage), avail: Object.fromEntries(storages.map((s) => [s.storage, s.avail])), bridges: bridges ?? (reading ? [] : null),
    names: new Set(fleet.guests.map((g) => String(g.name ?? '').toLowerCase())), usedIds: new Set(fleet.guests.map((g) => g.vmid)),
  })
  const errors = reading ? [] : batch.errors
  const fieldError = (id) => errors.find((e) => e.field === id)?.msg.replace(/^[^:]+: /, '')
  const set = (patch) => { setRefused(null); setForm((f) => ({ ...f, ...patch })) }
  const again = () => { setRefused(null); got.again() }
  const taken = batch.rows.filter((r) => !r.out).length
  const left = batch.rows.length - taken
  const unknownSize = batch.rows.some((r) => !r.out && r.size == null)
  // a VM that is another one now was read again: it can be sent as it is shown
  const blocking = refused && !refused.reread ? messageOf(refused.err) : null
  const why = unsure ? 'Look at the tasks first.' : busy ? null : !gate.allowed ? gate.reason : reading ? `Reading ${count(vms.length)}…` : !taken ? 'None of these can be imported.'
    : errors.length ? `Fix first: ${errors[0].msg}.` : blocking
  const showWhy = () => {
    if (errors.length) focusFirstProblem({ errors, root: formRef.current, fallback: tableRef.current })
    else focusProblem(blocking ? refusedRef.current ?? tableRef.current : tableRef.current)
  }

  const notesOf = (r) => {
    if (r.out) return [{ tone: 'red', chip: 'Left out', ...r.out }]
    const notes = [
      ...(refused && refused.volid === r.volid ? [refused.reread ? { tone: 'amber', chip: 'Changed', text: messageOf(refused.err) } : { tone: 'red', chip: 'Refused', text: messageOf(refused.err) }] : []),
      ...r.errors.map((e) => ({ tone: 'red', chip: 'Fix', text: e.msg })),
      ...r.warnings.map((p) => ({ tone: 'amber', chip: 'Warning', text: p.text, fix: p.fix })),
    ]
    return notes.length ? notes : [{ tone: 'green', chip: 'Ready' }]
  }

  const submit = async (ev) => {
    ev.preventDefault()
    if (why || busy) return
    const { items } = batch
    setRefused(null)
    setBusy(true)
    try {
      const out = await ops.createImports(items)
      if (!out?.job) { setUnsure(new Error('The answer names no job')); return }
      const title = `Import ${count(items.length)} from ${storage}`
      trackJob(out.job, { kind: 'import', title, chains: items.map((b, i) => ({ vmid: out.vms?.[i]?.vmid ?? b.vmid ?? '', name: b.name, node: b.node, status: 'pending', steps: [] })) })
      // the plan is made with the import here, so what it warns of is told now
      const warned = items.flatMap((b, i) => { const d = known.find((v) => v.volid === b.volume)?.d; return d ? newWarnings(d, out.vms?.[i]?.warnings ?? []).map((w) => `${b.name}: ${safeText(w)}`) : [] })
      toast({ tone: warned.length ? 'warn' : 'info', title: `Importing ${count(items.length)} on ${node}`, body: [items.length === 1 ? 'The VM is not started.' : 'One after another. The VMs are not started.', ...warned].join(' '), job: out.job })
      onStarted?.()
      onClose()
    } catch (err) {
      if (outcomeUnknown(err)) { setUnsure(err); return }
      const reread = ['import_changed', 'not_importable', 'not_found'].includes(err.code)
      setRefused({ err, reread, volid: items[err.body?.index]?.volume ?? null })
      if (reread) got.again()
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open wide onClose={onClose} title={`Import from ${storage}`} labelledBy="import-many-t"
      footer={(
        <>
          <button type="button" className={btnNeutral} onClick={onClose}>Cancel</button>
          <SubmitButton form="import-many-form" className={btnPrimary} reason={why} reasonTone={errors.length || blocking || (known && !reading && !taken) ? 'danger' : 'muted'} onBlocked={showWhy} busy={busy || reading} disabled={busy} testid="import-many-submit">
            {busy ? 'Starting…' : `Import ${count(known ? taken : vms.length)}`}
          </SubmitButton>
        </>
      )}>
      <form id="import-many-form" ref={formRef} onSubmit={submit} noValidate className="space-y-4" data-testid="import-many">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-[1fr_1.6fr_1fr_6rem]">
          <Field id="imp-node" label="Node"><Select id="imp-node" value={node} onChange={(n) => { setRefused(null); setNode(n) }} options={nodes} testid="many-node" /></Field>
          <Field id="imp-target" label="Target storage" error={fieldError('imp-target')}>
            {(a) => <Select {...a} value={batch.target} onChange={(target) => set({ target })} testid="many-target" options={withOwn(storages.map(storageOption), batch.target)} />}
          </Field>
          <Field id="imp-bridge" label="Bridge" error={fieldError('imp-bridge')}>
            {(a) => <Select {...a} value={batch.bridge} onChange={(bridge) => set({ bridge })} testid="many-bridge" options={withOwn((bridges ?? []).map((b) => ({ value: b, label: b })), batch.bridge)} />}
          </Field>
          <Field id="imp-vlan" label="VLAN" error={fieldError('imp-vlan')}>{(a) => <NumberInput {...a} value={form.vlan} onChange={(vlan) => set({ vlan })} placeholder="none" testid="many-vlan" />}</Field>
        </div>
        {!known && <p role="status" className={`text-sm ${muted}`}>Reading {count(vms.length)}…</p>}
        {known && (
          <table ref={tableRef} tabIndex={-1} className="w-full text-left text-sm focus:outline-none" aria-label="VMs to import" data-testid="many-table">
            <thead className={`text-xs uppercase ${muted}`}><tr><th scope="col" className="py-1 pr-3 font-medium">Name</th><th scope="col" className="w-28 pr-3 font-medium">VM ID</th><th scope="col" className="hidden pr-3 font-medium sm:table-cell">Size</th><th scope="col" className="hidden font-medium sm:table-cell sm:w-2/5">State</th></tr></thead>
            <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
              {batch.rows.map((r, i) => {
                const notes = notesOf(r)
                const source = rowName(vms[i])
                const size = r.size == null ? 'Not known' : formatBytes(r.size)
                const wrong = (field) => (r.errors.some((e) => e.field === `${field}-${i}`) ? true : undefined)
                return (
                  <tr key={r.volid} className="align-top" data-testid="many-row" data-volid={r.volid} data-out={r.out ? '' : undefined}>
                    <td className="py-2 pr-3">
                      {r.out ? <span className={`block break-all py-1.5 font-mono ${muted}`}>{source}</span> : (
                        <input id={`vm-name-${i}`} aria-label={`Name of ${source}`} aria-invalid={wrong('vm-name')} aria-describedby={`many-notes-${i}`} value={r.name} maxLength={63} autoComplete="off" spellCheck={false}
                          onChange={(e) => set({ names: { ...form.names, [r.volid]: e.target.value } })} className={`w-full font-mono ${input}`} data-testid="many-name" />
                      )}
                      <span className="mt-1.5 block space-y-1.5 sm:hidden"><span className={`block font-mono text-xs ${muted}`}>{size}</span><Notes notes={notes} /></span>
                    </td>
                    <td className="py-2 pr-3">
                      {r.out ? <span className={`block py-1.5 ${muted}`}>—</span> : (
                        <NumberInput id={`vm-id-${i}`} aria-label={`VM ID of ${source}`} aria-invalid={wrong('vm-id')} aria-describedby={`many-notes-${i}`} value={r.vmid} placeholder="next free"
                          onChange={(vmid) => set({ ids: { ...form.ids, [r.volid]: vmid } })} testid="many-vmid" />
                      )}
                    </td>
                    <td className="hidden whitespace-nowrap py-3.5 pr-3 font-mono tabular-nums sm:table-cell">{size}</td>
                    <td className="hidden py-3 sm:table-cell"><Notes id={`many-notes-${i}`} notes={notes} /></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
        {refused && !refused.volid && <p ref={refusedRef} tabIndex={-1} role="alert" className="text-sm text-rose-800 focus:outline-none dark:text-rose-300" data-testid="many-refused">{messageOf(refused.err)}</p>}
        {known && !reading && (left > 0 || refused) && <button type="button" className={btnNeutral} onClick={again} data-testid="many-again"><RotateCw aria-hidden="true" className="h-4 w-4" />Check again</button>}
        {known && taken > 0 && (
          <div className="space-y-1 text-sm" data-testid="many-sum">
            <p>{count(taken)} on <span className="font-mono">{node}</span>: {formatBytes(batch.bytes)}{unknownSize ? ' and disks of unknown size' : ''} on <span className="font-mono">{batch.target || '—'}</span>. {taken === 1 ? 'It is not started and gets new MAC addresses' : 'They are not started and get new MAC addresses'}.</p>
            <p className={muted}>Linux gets VirtIO; other systems get SATA and E1000E, which start without extra drivers.</p>
          </div>
        )}
        {unsure && <p role="alert" data-testid="many-unsure" className="text-sm text-rose-800 dark:text-rose-300">{messageOf(unsure).replace(/\.$/, '')}. It is not known whether the import started: look at the tasks of {node}.</p>}
      </form>
    </Dialog>
  )
}
