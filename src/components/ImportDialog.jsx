// SPDX-License-Identifier: AGPL-3.0-or-later
// Import: one dialog that makes a VM from a file on a storage or a VM of an ESXi host. The description of the file fills it, everything can be changed, and the API
// plans the request as it is typed. Only names and choices are sent: the API takes the disks from the file's description itself.
import { Plus, RotateCw, Trash2 } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { ops } from '../data'
import { formatBytes } from '../lib/format'
import { outcomeUnknown } from '../lib/fwforms'
import { fmtMiB } from '../lib/hw'
import { CONTROLLERS, NETS_MAX, NET_MODELS, addNet, driverNote, effective, filledFrom, importBody, importForm, importNodes, kindOf, newWarnings, osOptions, readDescription, rowName, stopOf, withOwn } from '../lib/imports'
import { diskStorages } from '../lib/newVm'
import { useMe } from '../lib/session'
import { trackJob, trackTask } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { onlineNodes, useBridges, useNextId, usePlan, usePools } from '../lib/useProv'
import { ParamTable } from '../pages/NewVm'
import Dialog from './Dialog'
import { SubmitButton, focusFirstProblem, focusProblem, useWriteGate } from './Gated'
import { Problems } from './ImportDetails'
import { Check, ErrorList, Field, NumberInput, Select, planBlock } from './prov/Form'
import { btnNeutral, btnPrimary, focusRing, input, muted } from './ui'

const grid = 'grid gap-3 sm:grid-cols-2'
const box = 'rounded-xl p-3 ring-1 ring-slate-200 dark:ring-white/[0.08]'
const messageOf = (e) => String(e?.message ?? e)

function Group({ id, title, children }) {
  return (
    <section aria-labelledby={`${id}-h`} id={id} className="space-y-3 scroll-mt-4">
      <h3 id={`${id}-h`} className="text-sm font-semibold">{title}</h3>
      {children}
    </section>
  )
}

function Disks({ d, form, set, storages, target, fieldError }) {
  const one = form.disks.length === 1
  const change = (key, patch) => set({ disks: form.disks.map((x) => (x.key === key ? { ...x, ...patch } : x)) })
  return (
    <ul className={`divide-y divide-slate-100 !py-0 dark:divide-white/[0.06] ${box}`} data-testid="imp-disks">
      {form.disks.map((x) => {
        const of = d.disks.find((y) => y.key === x.key)
        const wrong = fieldError(`imp-${x.key}`)
        const what = <span className="min-w-0 break-all"><span className="font-mono text-[13px]">{of?.file || x.key}</span> <span className={`whitespace-nowrap ${muted}`}>{of?.size ? formatBytes(of.size) : 'size not known'}</span></span>
        return (
          <li key={x.key} data-disk={x.key} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-2 text-sm">
            {one ? <span className="min-w-0 flex-1">{what}</span> : (
              <label className="flex min-w-0 flex-1 basis-48 items-start gap-2">
                <input type="checkbox" checked={x.take} onChange={(e) => change(x.key, { take: e.target.checked })} className={`mt-0.5 h-4 w-4 shrink-0 accent-cobalt ${focusRing}`} data-testid={`imp-take-${x.key}`} />{what}
              </label>
            )}
            {!one && x.take && (
              <span className="w-full sm:w-52">
                <Select id={`imp-${x.key}`} aria-label={`Storage of ${of?.file || x.key}`} aria-invalid={wrong ? true : undefined} value={x.storage} onChange={(storage) => change(x.key, { storage })} testid={`imp-storage-${x.key}`}
                  options={[{ value: '', label: `${target || 'Target'} (target)` }, ...withOwn(storages.filter((s) => s.storage !== target).map((s) => ({ value: s.storage, label: s.storage })), x.storage)]} />
              </span>
            )}
          </li>
        )
      })}
    </ul>
  )
}

function Nets({ d, form, set, nets, bridges, fieldError }) {
  const change = (key, patch) => set({ nets: form.nets.map((n) => (n.key === key ? { ...n, ...patch } : n)) })
  return (
    <div className="space-y-2" data-testid="imp-nets">
      {nets.map((n) => (
        <fieldset key={n.key} className={box} data-net={n.key}>
          <legend className="sr-only">Network card {n.key}</legend>
          <div className="grid grid-cols-2 items-end gap-3 sm:grid-cols-[1fr_1fr_6rem_auto]">
            <Field id={`imp-${n.key}`} label={`${n.key} · Bridge`}>
              <Select id={`imp-${n.key}`} aria-invalid={fieldError(`imp-${n.key}`) ? true : undefined} value={n.bridge} onChange={(bridge) => change(n.key, { bridge })} testid={`imp-bridge-${n.key}`}
                options={withOwn([...(n.bridge ? [] : [{ value: '', label: 'Choose…' }]), ...(bridges ?? []).map((b) => ({ value: b, label: b }))], n.bridge)} />
            </Field>
            <Field id={`imp-${n.key}-model`} label="Model"><Select id={`imp-${n.key}-model`} value={n.model} onChange={(model) => change(n.key, { model })} options={NET_MODELS} testid={`imp-model-${n.key}`} /></Field>
            <Field id={`imp-${n.key}-vlan`} label="VLAN">
              <NumberInput id={`imp-${n.key}-vlan`} aria-invalid={fieldError(`imp-${n.key}-vlan`) ? true : undefined} value={n.vlan} onChange={(vlan) => change(n.key, { vlan })} placeholder="none" testid={`imp-vlan-${n.key}`} />
            </Field>
            <button type="button" className={`${btnNeutral} justify-self-end px-2`} aria-label={`Remove network card ${n.key}`} onClick={() => set({ nets: form.nets.filter((x) => x.key !== n.key) })} data-testid={`imp-remove-${n.key}`}><Trash2 aria-hidden="true" className="h-4 w-4" /></button>
          </div>
          {n.mac && <div className="mt-2"><Check checked={n.keep_mac} onChange={(keep_mac) => change(n.key, { keep_mac })} testid={`imp-mac-${n.key}`}>Keep MAC address <span className="font-mono text-[13px]">{n.mac}</span></Check></div>}
        </fieldset>
      ))}
      <button type="button" className={btnNeutral} onClick={() => set(addNet(form, d))} disabled={form.nets.length >= NETS_MAX} data-testid="imp-net-add"><Plus aria-hidden="true" className="h-4 w-4" />Add network card</button>
    </div>
  )
}

export default function ImportDialog({ fleet, node: from, storage, row, onClose }) {
  const gate = useWriteGate()
  const { me } = useMe()
  const cfg = fleet.storageConfig.find((s) => s.storage === storage)
  const nodes = useMemo(() => importNodes(cfg, onlineNodes(fleet), from), [fleet, cfg, from])
  const what = kindOf(row) === 'esxi' ? 'VM' : 'file'
  const [node, setNode] = useState(from)
  const got = useAsync(async () => readDescription(await ops.importDescription(node, storage, row.volid)), [node, storage, row.volid])
  const [form, setForm] = useState(null)
  const [filled, setFilled] = useState(null)  // what filled the form
  const [changed, setChanged] = useState(false)
  const [round, setRound] = useState(0)
  const [busy, setBusy] = useState(false)
  const [refused, setRefused] = useState(null)
  const [unsure, setUnsure] = useState(null)  // sent, and no answer says whether it began: never sent again from here
  const formRef = useRef(null)
  const errorsRef = useRef(null)
  const problemsRef = useRef(null)
  const bridgeList = useBridges([node])
  const pools = usePools()
  const nextId = useNextId()

  const d = got.own ? got.data : null
  const last = useRef(null)
  if (d) last.current = d
  const shown = d ?? last.current
  // Another description than the one that filled the form: the file has changed, so the form is filled again.
  useEffect(() => {
    if (!d || filled === filledFrom(d)) return
    setChanged(filled !== null)
    setFilled(filledFrom(d))
    setForm(importForm(d))
  }, [d, filled])

  const storages = useMemo(() => diskStorages(fleet, node), [fleet, node])
  const bridges = bridgeList.own ? bridgeList.data?.byNode[node]?.map((b) => b.iface) ?? null : null
  const ctx = useMemo(() => ({
    node, targets: storages.map((s) => s.storage), bridges,
    names: new Set(fleet.guests.map((g) => String(g.name ?? '').toLowerCase())), usedIds: new Set(fleet.guests.map((g) => g.vmid)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [node, storages, fleet, bridges?.join(',')])
  const reading = !d || filled !== filledFrom(d) || !bridgeList.own || (bridgeList.loading && !bridgeList.data)
  const stop = stopOf(d)
  const { body, errors } = form && d && !reading ? importBody(form, d, storage, ctx) : { body: null, errors: [] }
  const plan = usePlan((x) => ops.planImport(x.body), gate.allowed && body && !stop && !unsure ? { body, round } : null)
  const again = () => { setRefused(null); got.again(); setRound((n) => n + 1) }
  // The plan found another file than the description on screen: read it again, once for each description.
  const reread = useRef(null)
  useEffect(() => {
    if (plan.error?.code !== 'import_changed' || reread.current === d?.seen) return
    reread.current = d?.seen
    got.again()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plan.error])
  useEffect(() => { setRefused(null) }, [form, node])

  const set = (patch) => setForm((f) => ({ ...f, ...patch }))
  const fieldError = (id) => errors.find((e) => e.field === id)?.msg.replace(/^[^:]+: /, '')
  const e = form && shown ? effective(form, shown, ctx) : null
  const answer = body && !plan.busy ? plan : { plan: null, error: null }
  const refusal = refused ?? answer.error
  // One list: what the description says, what the plan warns of, why it was refused.
  const problems = shown ? [...shown.problems, ...newWarnings(shown, answer.plan?.warnings ?? []).map((text) => ({ code: 'plan', level: 'warn', text, fix: null })),
    ...(refusal ? [{ code: refusal.code ?? 'refused', level: 'stop', text: messageOf(refusal), fix: typeof refusal.body?.fix === 'string' ? refusal.body.fix : null }] : [])] : []
  const block = planBlock({ busy, busyText: 'Starting…', errors, plan })
  const readError = got.error ?? got.refreshError
  const why = unsure ? 'Look at the tasks first.' : busy ? null : !gate.allowed ? gate.reason : readError ? `The ${what} could not be read.` : stop ? stop.text : reading || !form ? `Reading the ${what}…` : refusal ? messageOf(refusal) : block?.reason ?? null
  const showWhy = () => {
    if (!stop && errors.length) focusFirstProblem({ errors, root: formRef.current, fallback: errorsRef.current })
    else focusProblem(problemsRef.current)
  }

  const submit = async (ev) => {
    ev.preventDefault()
    if (why || busy) return
    setBusy(true)
    try {
      const out = await ops.createImport(body)
      const title = `Import ${body.name}`
      if (out?.job) trackJob(out.job, { title, chains: [{ vmid: out.vmid, name: body.name, node: out.node, status: 'running', steps: [] }] })
      else if (out?.upid) trackTask(out, { label: title, target: `VM ${out.vmid} on ${out.node}`, by: me?.user ?? null, vmid: out.vmid })
      else { setUnsure(new Error('The answer names no task')); return }
      toast({ tone: 'info', title: `Importing ${body.name} (VM ${out.vmid}) on ${out.node}`, body: 'Follow it in Tasks. The VM is not started.' })
      onClose()
    } catch (err) {
      if (outcomeUnknown(err)) setUnsure(err)
      else { setRefused(err); if (err.code === 'import_changed') got.again() }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open wide onClose={onClose} title={`Import ${rowName(row)}`} labelledBy="import-t"
      footer={(
        <>
          <button type="button" className={btnNeutral} onClick={onClose}>Cancel</button>
          <SubmitButton form="import-form" className={btnPrimary} reason={why} reasonTone={stop || refusal || block?.tone ? 'danger' : 'muted'} onBlocked={showWhy} busy={busy || (!why ? false : !!block?.busy && !stop)} disabled={busy} testid="import-submit">{busy ? 'Starting…' : 'Import'}</SubmitButton>
        </>
      )}>
      <form id="import-form" ref={formRef} onSubmit={submit} noValidate className="space-y-5" data-testid="import-dialog">
        {readError && <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="import-error">{messageOf(readError)}</p>}
        {changed && <p role="status" className="text-sm text-amber-900 dark:text-amber-200" data-testid="import-changed">The {what} has changed: the settings were filled in again.</p>}
        {!shown && !readError && <p role="status" className={`text-sm ${muted}`}>Loading…</p>}
        <div ref={problemsRef} tabIndex={-1} className="space-y-2 focus:outline-none" aria-live="polite">
          {problems.length > 0 && <Problems problems={problems} />}
          {(problems.some((p) => p.level === 'stop') || readError) && <button type="button" className={btnNeutral} onClick={again} data-testid="import-again"><RotateCw aria-hidden="true" className="h-4 w-4" />Check again</button>}
        </div>
        {form && e && shown?.disks.length > 0 && (
          <>
            <Group id="imp-general" title="General">
              <div className={grid}>
                <Field id="vm-name" label="Name" error={fieldError('vm-name')}>{(a) => <input {...a} value={form.name} onChange={(x) => set({ name: x.target.value })} maxLength={63} autoComplete="off" spellCheck={false} className={`w-full font-mono ${input}`} data-testid="imp-name" />}</Field>
                <Field id="vm-id" label="VM ID" error={fieldError('vm-id')}>{(a) => <NumberInput {...a} value={form.vmid} onChange={(vmid) => set({ vmid })} placeholder={nextId.data ? String(nextId.data) : 'next free'} testid="imp-vmid" />}</Field>
                <Field id="imp-node" label="Node"><Select id="imp-node" value={node} onChange={setNode} options={nodes} testid="imp-node" /></Field>
                <Field id="vm-ostype" label="OS type" error={fieldError('vm-ostype')}>{(a) => <Select {...a} value={form.ostype} onChange={(ostype) => set({ ostype })} options={osOptions(form.ostype)} testid="imp-ostype" />}</Field>
                <Field id="vm-pool" label="Pool" error={fieldError('vm-pool')} hint={pools.error ? 'Pools could not be read' : undefined}>
                  <Select id="vm-pool" value={form.pool} onChange={(pool) => set({ pool })} options={[{ value: '', label: 'None' }, ...(pools.data ?? []).map((p) => ({ value: p.poolid, label: p.poolid }))]} testid="imp-pool" />
                </Field>
                <Field id="vm-tags" label="Tags" error={fieldError('vm-tags')}>{(a) => <input {...a} value={form.tags} onChange={(x) => set({ tags: x.target.value })} className={`w-full ${input}`} data-testid="imp-tags" />}</Field>
              </div>
            </Group>
            <Group id="imp-system" title="System">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Field id="vm-cores" label="Cores" error={fieldError('vm-cores')}>{(a) => <NumberInput {...a} value={form.cores} onChange={(cores) => set({ cores })} testid="imp-cores" />}</Field>
                <Field id="vm-sockets" label="Sockets" error={fieldError('vm-sockets')}>{(a) => <NumberInput {...a} value={form.sockets} onChange={(sockets) => set({ sockets })} testid="imp-sockets" />}</Field>
                <Field id="vm-memory" label="Memory (MiB)" className="col-span-2" error={fieldError('vm-memory')} hint={/^[1-9]\d*$/.test(form.memory) ? fmtMiB(Number(form.memory)) : undefined}>{(a) => <NumberInput {...a} value={form.memory} onChange={(memory) => set({ memory })} testid="imp-memory" />}</Field>
              </div>
              <div className={grid}>
                <Field id="vm-bios" label="Firmware"><Select id="vm-bios" value={form.bios} onChange={(bios) => set({ bios })} options={[{ value: 'seabios', label: 'BIOS (SeaBIOS)' }, { value: 'ovmf', label: 'UEFI (OVMF), new EFI disk' }]} testid="imp-bios" /></Field>
                <Field id="imp-controller" label="Disk controller" error={fieldError('imp-controller')}>{(a) => <Select {...a} value={e.controller} onChange={(controller) => set({ controller })} options={CONTROLLERS} testid="imp-controller" />}</Field>
              </div>
              {driverNote(form) && <p className={`text-sm ${muted}`} data-testid="imp-drivers">{driverNote(form)}</p>}
              <Check checked={form.agent} onChange={(agent) => set({ agent })} testid="imp-agent">QEMU guest agent is installed in the VM</Check>
            </Group>
            <Group id="imp-storage" title="Disks">
              <div className={grid}>
                <Field id="imp-target" label="Target storage" error={fieldError('imp-target')}>
                  {(a) => <Select {...a} value={e.target} onChange={(target) => set({ target })} testid="imp-target" options={withOwn(storages.map((s) => ({ value: s.storage, label: `${s.storage} (${formatBytes(s.avail)} free)` })), e.target)} />}
                </Field>
                {shown.needs_working && shown.working.length > 0 && (
                  <Field id="imp-working" label="Working storage (to unpack)" error={fieldError('imp-working')}>
                    {(a) => <Select {...a} value={e.working} onChange={(working) => set({ working })} testid="imp-working"
                      options={withOwn([...(e.working ? [] : [{ value: '', label: 'Choose…' }]), ...shown.working.map((w) => ({ value: w.storage, label: `${w.storage} (${formatBytes(w.avail)} free)` }))], e.working)} />}
                  </Field>
                )}
              </div>
              <Disks d={shown} form={form} set={set} storages={storages} target={e.target} fieldError={fieldError} />
            </Group>
            <Group id="imp-network" title="Network"><Nets d={shown} form={form} set={set} nets={e.nets} bridges={ctx.bridges} fieldError={fieldError} /></Group>
            {!stop && <ErrorList errors={errors} ref={errorsRef} />}
            {answer.plan && (
              <div className="space-y-2 text-sm" data-testid="import-plan">
                <p>VM <span className="font-mono">{answer.plan.vmid}</span> on <span className="font-mono">{answer.plan.node}</span>: {formatBytes(answer.plan.bytes)}{answer.plan.working_bytes ? `, and ${formatBytes(answer.plan.working_bytes)} on ${e.working} while it unpacks` : ''}. It is not started.</p>
                <details><summary className={`w-fit cursor-pointer rounded ${focusRing}`}>Parameters</summary><div className="mt-2"><ParamTable params={answer.plan.params ?? {}} testid="import-params" /></div></details>
              </div>
            )}
          </>
        )}
        {unsure && <p role="alert" data-testid="import-unsure" className="text-sm text-rose-800 dark:text-rose-300">{messageOf(unsure).replace(/\.$/, '')}. It is not known whether the import started: look at the tasks of {node}.</p>}
      </form>
    </Dialog>
  )
}
