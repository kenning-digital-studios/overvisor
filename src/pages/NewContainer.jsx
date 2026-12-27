// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 4: New container: the New VM page's frame (pages/NewVm.jsx) with a container's sections, planned by the API as it is typed
// (POST /cts/plan). Overvisor makes unprivileged containers only: that is not a choice here, and nothing it never sends has a field.
// The password: it lives in this component alone and in no plan, and is gone after the request, whatever the answer.
import { Box, ChevronRight } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext } from '../lib/router'
import { GatedButton, focusFirstProblem, focusProblem, useWriteGate } from '../components/Gated'
import { CtDnsForm, CtNetForm } from '../components/ct/CtEditForms'
import CtTemplates from '../components/ct/CtTemplates'
import { Check, ErrorList, Field, JumpList, NumberInput, Section, Select, planBlock } from '../components/prov/Form'
import Placement from '../components/prov/Placement'
import SshKeys from '../components/prov/SshKeys'
import { Loading, PageError, btnPrimary, focusRing, input, muted } from '../components/ui'
import { IS_LIVE, ops } from '../data'
import { NESTING_TEXT } from '../lib/ctEdit'
import { fmtGiB, fmtMiB } from '../lib/hw'
import { invalidate } from '../lib/invalidate'
import { MAY_BE_MADE, PASSWORD_BYTES, PASSWORD_MAX, PASSWORD_MIN, initialCt, mayBeMade, planWarnings, reviewRows, rootStorages, templateStorages, toCtBody, withoutPassword } from '../lib/newCt'
import { trackJob } from '../lib/taskStore'
import { useAsync } from '../lib/useAsync'
import { onlineNodes, useBridges, useCtTemplates, useNextId, usePlan, usePools } from '../lib/useProv'
import { ParamTable, Warnings } from './NewVm'

const SECTIONS = [
  { id: 'template', title: 'Template' }, { id: 'general', title: 'General' }, { id: 'disk', title: 'Root disk' }, { id: 'size', title: 'CPU and memory' },
  { id: 'network', title: 'Network' }, { id: 'signin', title: 'Sign-in' }, { id: 'options', title: 'Options' }, { id: 'review', title: 'Review' },
]
const STEP = { create: (id) => `Create container ${id}`, check: () => 'Check its configuration', ha: () => 'Add to HA', start: () => 'Start' }

export default function NewContainer() {
  const fleet = useOutletContext()
  if (!IS_LIVE) {
    return (
      <div className="space-y-2">
        <h1 className="text-xl font-semibold">New container</h1>
        <p className={muted}>Prototype data: there is no cluster to create a container on. This page works in the live console.</p>
      </div>
    )
  }
  if (fleet.error) return <PageError error={fleet.error} />
  if (!fleet.data) return <Loading />
  return <NewContainerForm fleet={fleet.data} />
}

function NewContainerForm({ fleet }) {
  const navigate = useNavigate()
  const gate = useWriteGate()
  const nodes = useMemo(() => onlineNodes(fleet), [fleet])
  const bridges = useBridges(nodes)
  const templates = useCtTemplates(fleet)
  const pools = usePools()
  const nextId = useNextId()
  const saved = useAsync(() => ops.sshKeys(), [])
  // As on the Deploy page: a key saved here counts before the list has it.
  const [justSaved, setJustSaved] = useState([])
  useEffect(() => setJustSaved([]), [saved.data])
  const savedKeys = useMemo(() => (justSaved.length ? [...(saved.data ?? []), ...justSaved] : saved.data), [saved.data, justSaved])
  const [form, setForm] = useState(null)
  const [password, setPassword] = useState('')
  const [emptied, setEmptied] = useState(false) // after a refusal, until the field is touched again
  const passwordRef = useRef(null)
  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState(null)
  const [showAll, setShowAll] = useState(false)
  const formRef = useRef(null)
  const errorsRef = useRef(null)
  const reasonRef = useRef(null)
  const node = form?.node ?? 'auto'
  const storages = useMemo(() => rootStorages(fleet, node), [fleet, node])
  const sources = useMemo(() => templateStorages(fleet), [fleet])
  // null: the node's bridges could not be read, so nothing is said about them
  const bridgeRows = useMemo(() => (!bridges.data ? null : node === 'auto' ? bridges.data.rows : bridges.data.byNode[node] ?? null), [bridges.data, node])
  useEffect(() => {
    if (!form && bridges.data) setForm(initialCt({ storages: rootStorages(fleet, 'auto'), bridges: bridges.data.rows }))
  }, [form, bridges.data, fleet])

  const ctx = useMemo(() => ({
    names: new Set(fleet.guests.map((g) => String(g.name ?? '').toLowerCase())), usedIds: new Set(fleet.guests.map((g) => g.vmid)),
    templates: templates.data?.list ?? null, storages, bridges: bridgeRows, savedKeys: savedKeys ?? [],
  }), [fleet, templates.data, storages, bridgeRows, savedKeys])
  const { body, errors } = form ? toCtBody(form, { ...ctx, password, emptied }) : { body: null, errors: [] }
  const plan = usePlan(ops.ct.planCreate, gate.allowed ? body : null)

  if (bridges.error) return <PageError error={bridges.error} />
  if (!form) return <Loading />

  const set = (patch) => setForm((f) => ({ ...f, ...patch }))
  const fieldError = (id) => errors.find((e) => e.field === id)?.msg?.replace(/^[^:]+: /, '')
  const text = (k, extra = '') => ({ value: form[k], onChange: (e) => set({ [k]: e.target.value }), autoComplete: 'off', spellCheck: false, className: `w-full ${extra} ${input}` })
  const mib = (v) => (/^\d+$/.test(v) && Number(v) > 0 ? fmtMiB(Number(v)) : undefined)
  const disk = storages.find((s) => s.storage === form.storage)

  const block = planBlock({ busy, busyText: 'Creating…', errors, plan })
  const showProblem = () => {
    if (errors.length) focusFirstProblem({ errors, root: formRef.current, fallback: errorsRef.current })
    else focusProblem(reasonRef.current)
  }
  const submit = async () => {
    if (!gate.allowed || block) { showProblem(); return }
    setBusy(true)
    setSubmitError(null)
    const secret = password
    let out = null
    try {
      out = await ops.ct.create(secret ? { ...body, password: secret } : body)
      if (!out?.job) throw Object.assign(new Error('The answer could not be read'), { code: 'network' }) // it was cut off on the way
    } catch (e) {
      out = null
      setSubmitError(`${withoutPassword(e?.message ?? e, secret)}${mayBeMade(e) ? `. ${MAY_BE_MADE}` : ''}`)
      setEmptied(!!secret)
    } finally {
      if (passwordRef.current) passwordRef.current.value = ''
      setPassword('')
      setBusy(false)
    }
    if (!out) return
    trackJob(out.job, { kind: 'create-container', title: `Create container ${body.hostname}`,
      chains: [{ vmid: out.vmid, name: body.hostname, node: out.node, status: 'running', steps: plan.plan.steps.map((k, i) => ({ key: k, label: STEP[k]?.(out.vmid) ?? k, status: i ? 'pending' : 'running' })) }] })
    navigate(`/jobs/${out.job}`)
  }

  return (
    <div className="space-y-6">
      <nav aria-label="Breadcrumb" className={`flex items-center gap-1 text-sm ${muted}`}>
        <Link to="/guests" className={`rounded hover:underline ${focusRing}`}>Guests</Link>
        <ChevronRight aria-hidden="true" className="h-4 w-4" />
        <span aria-current="page">New container</span>
      </nav>
      <header className="space-y-1">
        <h1 className="flex items-center gap-2 text-2xl font-semibold"><Box aria-hidden="true" className="h-6 w-6" />New container</h1>
        {!gate.allowed && <p className="text-sm text-amber-900 dark:text-amber-200" data-testid="gate-reason">You can look, not create: {gate.reason}.</p>}
      </header>

      <div className="grid gap-6 lg:grid-cols-[10rem_minmax(0,1fr)]">
        <JumpList items={SECTIONS} />
        <form ref={formRef} className="min-w-0 space-y-6" onSubmit={(e) => { e.preventDefault(); submit() }} noValidate data-testid="new-ct-form">
          <Section id="template" title="Template">
            <div id="ct-template" className="scroll-mt-24">
              <CtTemplates templates={templates} storages={sources} value={form.template} onChange={(template) => set({ template })} node={form.node} />
            </div>
          </Section>

          <Section id="general" title="General">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="ct-hostname" label="Host name" error={fieldError('ct-hostname')}>{(a) => <input {...a} {...text('hostname', 'font-mono')} maxLength={63} data-testid="ct-hostname" />}</Field>
              <Field id="ct-node" label="Node">
                <Select id="ct-node" value={form.node} onChange={(n) => set({ node: n })} testid="ct-node" options={[{ value: 'auto', label: 'Auto (most free memory)' }, ...nodes.map((n) => ({ value: n, label: n }))]} />
              </Field>
              <Field id="ct-id" label="ID" error={fieldError('ct-id')}>
                {(a) => <NumberInput {...a} value={form.vmid} onChange={(vmid) => set({ vmid })} placeholder={nextId.data ? `${nextId.data} (next free)` : 'next free'} testid="ct-id" />}
              </Field>
              <Field id="ct-pool" label="Pool" error={fieldError('ct-pool')} hint={pools.error ? 'Pools could not be read' : undefined}>
                <Select id="ct-pool" value={form.pool} onChange={(pool) => set({ pool })} testid="ct-pool" options={[{ value: '', label: 'None' }, ...(pools.data ?? []).map((p) => ({ value: p.poolid, label: p.comment ? `${p.poolid} · ${p.comment}` : p.poolid }))]} />
              </Field>
            </div>
          </Section>

          <Section id="disk" title="Root disk">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="ct-storage" label="Storage" error={fieldError('ct-storage')} hint={disk && Number.isFinite(disk.avail) ? `${fmtGiB(disk.avail)} free${form.node === 'auto' && disk.nodes.length > 1 && !disk.shared ? ' on the fullest node' : ''}` : undefined}>
                <Select id="ct-storage" value={form.storage} onChange={(storage) => set({ storage })} testid="ct-storage"
                  options={[...(disk ? [] : [{ value: form.storage, label: form.storage || 'Choose…' }]), ...storages.map((s) => ({ value: s.storage, label: `${s.storage} (${s.type}${s.shared ? ', shared' : ''})` }))]} />
              </Field>
              <Field id="ct-size" label="Size (GiB)" error={fieldError('ct-size')}>{(a) => <NumberInput {...a} value={form.size_gb} onChange={(size_gb) => set({ size_gb })} testid="ct-size" />}</Field>
            </div>
          </Section>

          <Section id="size" title="CPU and memory">
            <div className="grid gap-4 sm:grid-cols-3">
              <Field id="ct-cores" label="Cores" error={fieldError('ct-cores')}>{(a) => <NumberInput {...a} value={form.cores} onChange={(cores) => set({ cores })} testid="ct-cores" />}</Field>
              <Field id="ct-memory" label="Memory (MiB)" error={fieldError('ct-memory')} hint={mib(form.memory)}>{(a) => <NumberInput {...a} value={form.memory} onChange={(memory) => set({ memory })} testid="ct-memory" />}</Field>
              <Field id="ct-swap" label="Swap (MiB)" error={fieldError('ct-swap')} hint={mib(form.swap)}>{(a) => <NumberInput {...a} value={form.swap} onChange={(swap) => set({ swap })} testid="ct-swap" />}</Field>
            </div>
          </Section>

          <Section id="network" title="Network">
            <div id="ct-net" className="scroll-mt-24 space-y-3">
              <CtNetForm value={form.net} onChange={(net) => set({ net })} choices={{ bridges: bridgeRows }} />
              {errors.filter((e) => e.field === 'ct-net').map((e) => <p key={e.msg} className="text-sm text-rose-800 dark:text-rose-300" data-testid="ct-net-error">{e.msg.replace(/^Network: /, '')}</p>)}
            </div>
            <div id="ct-dns" className="scroll-mt-24 space-y-3">
              <CtDnsForm value={form} onChange={setForm} />
              {errors.filter((e) => e.field === 'ct-dns').map((e) => <p key={e.msg} className="text-sm text-rose-800 dark:text-rose-300" data-testid="ct-dns-error">{e.msg}</p>)}
            </div>
          </Section>

          <Section id="signin" title="Sign-in">
            <SshKeys saved={savedKeys} readError={saved.error ?? saved.refreshError} chosen={form.saved} onChoose={(s) => set({ saved: s })} pasted={form.pasted} onPaste={(pasted) => set({ pasted })}
              error={fieldError('dep-keys')} hint="Public keys only (the .pub file), for root."
              onSaved={(k) => { setJustSaved((l) => [...l, k]); invalidate({}) }} onForgot={(id) => { setJustSaved((l) => l.filter((k) => k.id !== id)); invalidate({}) }} />
            <Field id="ct-password" label="Password of root (optional)" error={fieldError('ct-password')} hint={`${PASSWORD_MIN} to ${PASSWORD_MAX} characters, at most ${PASSWORD_BYTES} bytes`}>
              {/* not controlled: React would write its value into the document as an attribute; no name, so no form could ever send it */}
              {(a) => <input {...a} ref={passwordRef} type="password" autoComplete="new-password" onChange={(e) => { setPassword(e.target.value); setEmptied(false) }} className={`w-full max-w-xs ${input}`} data-testid="ct-password" />}
            </Field>
          </Section>

          <Section id="options" title="Options">
            <div className="space-y-3">
              <Check checked={form.nesting} onChange={(nesting) => set({ nesting })} testid="ct-nesting" hint={NESTING_TEXT}>Nesting</Check>
              <Check checked={form.onboot} onChange={(onboot) => set({ onboot })} testid="ct-onboot">Start at boot</Check>
              <Check checked={form.start} onChange={(start) => set({ start })} testid="ct-start">Start it when it is created</Check>
              <Check checked={form.ha} onChange={(ha) => set({ ha })} testid="ct-ha">High availability</Check>
              <Field id="ct-tags" label="Tags" error={fieldError('ct-tags')} className="max-w-md">{(a) => <input {...a} {...text('tags')} placeholder="separated by spaces" data-testid="ct-tags" />}</Field>
            </div>
          </Section>

          <Section id="review" title="Review">
            <ErrorList errors={errors} ref={errorsRef} />
            {body && plan.plan && (
              <div className="space-y-3" data-testid="create-summary">
                <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm" data-testid="ct-review">
                  {reviewRows(body, plan.plan, !!password).map(([k, v]) => <div key={k} className="contents"><dt className={muted}>{k}</dt><dd className="break-words font-medium" data-row={k}>{v}</dd></div>)}
                </dl>
                <Placement placement={plan.plan.placement} compact={!showAll} />
                {plan.plan.placement.auto && <button type="button" className={`text-sm text-cobalt underline underline-offset-2 dark:text-cobalt-pale ${focusRing}`} onClick={() => setShowAll((v) => !v)}>{showAll ? 'Hide the other nodes' : 'Show every node'}</button>}
                <Warnings list={planWarnings(plan.plan.warnings, !!password)} />
                <ParamTable params={{ ...plan.plan.params, ...(password ? { password: 'set' } : {}) }} />
              </div>
            )}
            {submitError && <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="create-error">{submitError}{emptied && <span className="block">The password field was emptied: type the password again.</span>}</p>}
            <GatedButton className={btnPrimary} testid="create-submit" label="Create container" live reasonRef={reasonRef}
              reason={block?.reason ?? null} reasonTone={block?.tone} busy={!!block?.busy} data-block={block?.kind ?? (busy ? 'busy' : undefined)} onClick={submit} onBlockedClick={showProblem}
              beside={<Link to="/guests" className={`self-start py-1.5 text-sm ${muted} underline underline-offset-2 ${focusRing}`}>Cancel</Link>}>
              {!(block?.busy && gate.allowed) && <Box aria-hidden="true" className="h-4 w-4" />}
              {busy ? 'Creating…' : 'Create container'}
            </GatedButton>
          </Section>
        </form>
      </div>
    </div>
  )
}
