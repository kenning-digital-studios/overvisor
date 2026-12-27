// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01: Deploy from template. Pick a template (cards), how many and their names, where (auto or a node; full or
// linked), cloud-init (user, SSH keys, addresses), size, HA, start. The Summary is the API's plan: every new VM's ID,
// name and node, and the calls it will make. Deploying starts one job (clones one at a time); its page follows it.
import { ChevronRight, Copy, Rocket } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext, useSearchParams } from '../lib/router'
import { GatedButton, focusFirstProblem, focusProblem, useWriteGate } from '../components/Gated'
import { Check, ErrorList, Field, JumpList, NumberInput, Section, Select, planBlock } from '../components/prov/Form'
import { diskStorages } from '../lib/newVm'
import Placement from '../components/prov/Placement'
import SshKeys from '../components/prov/SshKeys'
import TemplateCard from '../components/prov/TemplateCard'
import { Loading, PageError, btnPrimary, focusRing, input, muted } from '../components/ui'
import { IS_LIVE, ops } from '../data'
import { initialDeploy, toDeployBody } from '../lib/deployForm'
import { formatBytes } from '../lib/format'
import { invalidate } from '../lib/invalidate'
import { CLONE_TRADEOFF, linkedCloneBlockers } from '../lib/prov'
import { getSite } from '../lib/site'
import { trackJob } from '../lib/taskStore'
import { useAsync } from '../lib/useAsync'
import { onlineNodes, usePlan, usePools, useTemplates } from '../lib/useProv'
import { Warnings } from './NewVm'

const SECTIONS = [
  { id: 'template', title: 'Template' }, { id: 'names', title: 'How many, names' }, { id: 'placement', title: 'Placement' },
  { id: 'cloudinit', title: 'Cloud-init' }, { id: 'size', title: 'Size' }, { id: 'after', title: 'HA and start' }, { id: 'summary', title: 'Summary' },
]

export default function Deploy() {
  const fleet = useOutletContext()
  if (!IS_LIVE) {
    return (
      <div className="space-y-2">
        <h1 className="text-xl font-semibold">Deploy from template</h1>
        <p className={muted}>Prototype data: there is no cluster to deploy to. This page works in the live console.</p>
      </div>
    )
  }
  if (fleet.error) return <PageError error={fleet.error} />
  if (!fleet.data) return <Loading />
  return <DeployForm fleet={fleet.data} />
}

function DeployForm({ fleet }) {
  const navigate = useNavigate()
  const gate = useWriteGate()
  const [params, setParams] = useSearchParams()
  const templates = useTemplates()
  const pools = usePools()
  const saved = useAsync(() => ops.sshKeys(), [])
  // Keys saved here that the list does not have yet: a list that cannot be read again must not drop one that is ticked.
  const [justSaved, setJustSaved] = useState([])
  useEffect(() => setJustSaved([]), [saved.data])
  const savedKeys = useMemo(() => (justSaved.length ? [...(saved.data ?? []), ...justSaved] : saved.data), [saved.data, justSaved])
  // ?template=, else the site's usual one (site.json deploy.default_template) when the cluster has it
  const chosenId = Number(params.get('template')) || getSite().deploy.default_template
  const t = (templates.data ?? []).find((x) => x.vmid === chosenId) ?? null
  const [form, setForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState(null)
  const formRef = useRef(null)
  const errorsRef = useRef(null)
  const reasonRef = useRef(null)
  useEffect(() => { setForm(t ? initialDeploy(t) : null) }, [t?.vmid]) // eslint-disable-line react-hooks/exhaustive-deps

  const nodes = useMemo(() => onlineNodes(fleet), [fleet])
  const types = useMemo(() => Object.fromEntries((fleet.storageConfig ?? []).map((s) => [s.storage, s.type])), [fleet])
  const blockers = t ? linkedCloneBlockers(t.volumes ?? [], types) : []
  const ctx = useMemo(() => ({ names: new Set(fleet.guests.map((g) => String(g.name ?? '').toLowerCase())), savedKeys: savedKeys ?? [] }), [fleet, savedKeys])
  const out = form && t ? toDeployBody(form, t, ctx) : { body: null, errors: [], names: [] }
  const plan = usePlan((b) => ops.planDeploy(t.node, t.vmid, b), gate.allowed && t ? out.body : null)
  const storages = useMemo(() => diskStorages(fleet, form?.target ?? 'auto'), [fleet, form?.target])
  const haRules = (fleet.haRules ?? []).filter((r) => r.type === 'node-affinity')

  if (templates.error) return <PageError error={templates.error} />
  const set = (patch) => setForm((f) => ({ ...f, ...patch }))
  const fieldError = (id) => out.errors.filter((e) => e.field === id).map((e) => e.msg.replace(/^[^:]+: /, '')).join('; ') || undefined
  const ownTags = (t?.tags ?? []).filter((x) => x.toLowerCase() !== getSite().tags.template)
  const choose = (x) => setParams((p) => { p.set('template', String(x.vmid)); return p }, { replace: true })

  const block = planBlock({ busy, busyText: 'Deploying…', errors: out.errors, plan })
  // UI-03: a blocked Deploy is never silent (as New VM): the first field with an error, else the reason at the button.
  const showProblem = () => {
    if (out.errors.length) focusFirstProblem({ errors: out.errors, root: formRef.current, fallback: errorsRef.current })
    else focusProblem(reasonRef.current)
  }

  const submit = async () => {
    if (!gate.allowed || !t || block) { showProblem(); return }
    setBusy(true)
    setSubmitError(null)
    try {
      const r = await ops.deploy(t.node, t.vmid, out.body)
      const title = out.body.count > 1 ? `Deploy ${out.body.count} from ${t.name}` : `Deploy ${r.vms[0].name} from ${t.name}`
      trackJob(r.job, { title, chains: r.vms.map((v) => ({ ...v, status: 'pending', steps: plan.plan.steps.map((k) => ({ key: k, label: k, status: 'pending' })) })) })
      navigate(`/jobs/${r.job}`)
    } catch (e) {
      setSubmitError(e)
      setBusy(false)
    }
  }

  return (
    <div className="space-y-6">
      <nav aria-label="Breadcrumb" className={`flex items-center gap-1 text-sm ${muted}`}>
        <Link to="/guests" className={`rounded hover:underline ${focusRing}`}>Guests</Link>
        <ChevronRight aria-hidden="true" className="h-4 w-4" />
        <span aria-current="page">Deploy from template</span>
      </nav>
      <header className="space-y-1">
        <h1 className="flex items-center gap-2 text-2xl font-semibold"><Copy aria-hidden="true" className="h-6 w-6" />Deploy from template</h1>
        <p className={muted}>Clones 1 to 10 VMs from a template, one at a time, then applies cloud-init and sizes, and starts them.</p>
        {!gate.allowed && <p className="text-sm text-amber-900 dark:text-amber-200" data-testid="gate-reason">You can look, not deploy: {gate.reason}.</p>}
      </header>

      <div className="grid gap-6 lg:grid-cols-[10rem_minmax(0,1fr)]">
        <JumpList items={SECTIONS} />
        <form ref={formRef} className="min-w-0 space-y-6" onSubmit={(e) => { e.preventDefault(); submit() }} noValidate data-testid="deploy-form">
          <Section id="template" title="Template">
            {templates.loading && !templates.data ? <Loading /> : (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3" role="group" aria-label="Templates">
                {(templates.data ?? []).map((x) => <TemplateCard key={x.vmid} t={x} selected={x.vmid === chosenId} onSelect={choose} />)}
                {templates.data?.length === 0 && <p className={muted}>No templates in the cluster. Make one with New template, or convert a stopped VM.</p>}
              </div>
            )}
          </Section>

          {t && form && (
            <>
              <Section id="names" title="How many, and their names">
                <div className="grid gap-4 sm:grid-cols-[8rem_minmax(0,1fr)]">
                  <Field id="dep-count" label="How many" error={fieldError('dep-count')} hint="1 to 10">
                    {(a) => <NumberInput {...a} value={form.count} onChange={(count) => set({ count })} testid="dep-count" />}
                  </Field>
                  <fieldset className="space-y-2">
                    <legend className="text-sm font-medium">Names</legend>
                    <div className="flex flex-wrap gap-4 text-sm">
                      <label className="flex items-center gap-2"><input type="radio" name="naming" checked={form.naming === 'pattern'} onChange={() => set({ naming: 'pattern' })} />A pattern</label>
                      <label className="flex items-center gap-2"><input type="radio" name="naming" checked={form.naming === 'list'} onChange={() => set({ naming: 'list' })} data-testid="naming-list" />One name each</label>
                    </div>
                    {form.naming === 'pattern' ? (
                      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_7rem]">
                        <Field id="dep-pattern" label="Pattern" error={fieldError('dep-pattern')} hint="{n} becomes 1, 2, 3 … (from the first number).">
                          {(a) => <input {...a} value={form.pattern} onChange={(e) => set({ pattern: e.target.value })} spellCheck={false} className={`w-full font-mono ${input}`} data-testid="dep-pattern" />}
                        </Field>
                        <Field id="dep-first" label="First number" error={fieldError('dep-first')}>{(a) => <NumberInput {...a} value={form.first} onChange={(first) => set({ first })} />}</Field>
                      </div>
                    ) : (
                      <Field id="dep-names" label="Names" error={fieldError('dep-names')} hint="Space- or line-separated, one per VM.">
                        {(a) => <textarea {...a} value={form.list} onChange={(e) => set({ list: e.target.value })} rows={2} spellCheck={false} className={`w-full font-mono ${input}`} data-testid="dep-names" />}
                      </Field>
                    )}
                    {out.names.length > 0 && <p className={`text-xs ${muted}`} data-testid="dep-name-preview">{out.names.join(', ')}</p>}
                  </fieldset>
                </div>
              </Section>

              <Section id="placement" title="Placement">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field id="dep-target" label="Node" hint={form.target === 'auto' ? 'Each VM goes to the node with the most free memory at that point (the ones before it count).' : undefined}>
                    <Select id="dep-target" value={form.target} onChange={(target) => set({ target })} testid="dep-target"
                      options={[{ value: 'auto', label: 'Auto (most free memory)' }, ...nodes.map((n) => ({ value: n, label: n }))]} />
                  </Field>
                  <Field id="dep-pool" label="Pool">
                    <Select id="dep-pool" value={form.pool} onChange={(pool) => set({ pool })} options={[{ value: '', label: 'None' }, ...(pools.data ?? []).map((p) => ({ value: p.poolid, label: p.poolid }))]} />
                  </Field>
                  <Field id="dep-tags" label="Tags" error={fieldError('dep-tags')}
                    hint={`Space-separated, added to the template's${ownTags.length ? ` (${ownTags.join(', ')})` : ''}.${getSite().tags.template ? ` The "${getSite().tags.template}" tag is never copied.` : ''}`}>
                    {(a) => <input {...a} value={form.tags} onChange={(e) => set({ tags: e.target.value })} className={`w-full ${input}`} data-testid="dep-tags" />}
                  </Field>
                </div>
                <fieldset className="space-y-2">
                  <legend className="text-sm font-medium">Clone type</legend>
                  <label className="flex items-start gap-2 text-sm"><input type="radio" name="full" className="mt-0.5" checked={form.full} onChange={() => set({ full: true })} data-testid="dep-full" />
                    <span>Full clone<span className={`block text-xs ${muted}`}>{CLONE_TRADEOFF.full}</span></span></label>
                  <label className={`flex items-start gap-2 text-sm ${blockers.length ? 'opacity-60' : ''}`}><input type="radio" name="full" className="mt-0.5" checked={!form.full} disabled={blockers.length > 0} onChange={() => set({ full: false, storage: '' })} data-testid="dep-linked" />
                    <span>Linked clone<span className={`block text-xs ${muted}`}>{CLONE_TRADEOFF.linked}</span>
                      {blockers.length > 0 && <span className="block text-xs text-amber-900 dark:text-amber-200" data-testid="linked-blockers">Not possible for this template: {blockers.join('; ')}.</span>}</span></label>
                </fieldset>
                {form.full && (
                  <Field id="dep-storage" label="Disks on" hint="Empty: the same storage as the template's disks.">
                    <Select id="dep-storage" value={form.storage} onChange={(storage) => set({ storage })}
                      options={[{ value: '', label: `Same as the template (${[...new Set((t.disks ?? []).map((d) => d.storage))].join(', ')})` }, ...storages.map((s) => ({ value: s.storage, label: `${s.storage} · ${s.type} · ${formatBytes(s.avail)} free` }))]} />
                  </Field>
                )}
              </Section>

              <Section id="cloudinit" title="Cloud-init" hint={t.cloudinit ? `${t.name} has a cloud-init drive (${t.cloudinit_drive}).` : `${t.name} has no cloud-init drive: the clones boot as the template is.`}>
                {t.cloudinit ? (
                  <div className="space-y-4">
                    <Check checked={form.ciOn} onChange={(ciOn) => set({ ciOn })} testid="dep-ci-on">Set cloud-init for the new VMs</Check>
                    {form.ciOn && (
                      <>
                        <Field id="dep-user" label="User" error={fieldError('dep-user')} hint={t.ciuser ? `The template's: ${t.ciuser}` : 'Empty: the image\'s default user.'}>
                          {(a) => <input {...a} value={form.user} onChange={(e) => set({ user: e.target.value })} autoComplete="off" spellCheck={false} className={`w-full max-w-xs font-mono ${input}`} data-testid="dep-user" />}
                        </Field>
                        <SshKeys saved={savedKeys} readError={saved.error ?? saved.refreshError} chosen={form.saved} onChoose={(s) => set({ saved: s })} pasted={form.pasted} onPaste={(pasted) => set({ pasted })}
                          error={fieldError('dep-keys')} onSaved={(k) => { setJustSaved((l) => [...l, k]); invalidate({}) }}
                          onForgot={(id) => { setJustSaved((l) => l.filter((k) => k.id !== id)); invalidate({}) }} />
                        <fieldset className="space-y-2">
                          <legend className="text-sm font-medium">Address (first NIC)</legend>
                          <div className="flex flex-wrap gap-4 text-sm">
                            <label className="flex items-center gap-2"><input type="radio" name="ipmode" checked={form.ipMode === 'dhcp'} onChange={() => set({ ipMode: 'dhcp' })} />DHCP</label>
                            <label className="flex items-center gap-2"><input type="radio" name="ipmode" checked={form.ipMode === 'static'} onChange={() => set({ ipMode: 'static' })} data-testid="dep-static" />Static</label>
                          </div>
                          {form.ipMode === 'static' && (
                            <div className="grid gap-3 sm:grid-cols-2">
                              <Field id="dep-ip" label="Address/prefix" error={fieldError('dep-ip')} hint={Number(form.count) > 1 ? 'The first VM\'s; the next ones count up from it.' : 'IPv4 with its prefix, like 10.20.0.200/24.'}>
                                {(a) => <input {...a} value={form.ip} onChange={(e) => set({ ip: e.target.value })} spellCheck={false} placeholder="10.20.0.200/24" className={`w-full font-mono ${input}`} data-testid="dep-ip" />}
                              </Field>
                              <Field id="dep-gw" label="Gateway">{(a) => <input {...a} value={form.gw} onChange={(e) => set({ gw: e.target.value })} spellCheck={false} placeholder="10.20.0.1" className={`w-full font-mono ${input}`} data-testid="dep-gw" />}</Field>
                            </div>
                          )}
                        </fieldset>
                        <div className="grid gap-3 sm:grid-cols-2">
                          <Field id="dep-ns" label="DNS servers" error={fieldError('dep-ns')} hint="Empty: the node's.">{(a) => <input {...a} value={form.nameserver} onChange={(e) => set({ nameserver: e.target.value })} spellCheck={false} className={`w-full font-mono ${input}`} />}</Field>
                          <Field id="dep-search" label="Search domain" error={fieldError('dep-search')}>{(a) => <input {...a} value={form.searchdomain} onChange={(e) => set({ searchdomain: e.target.value })} spellCheck={false} className={`w-full font-mono ${input}`} />}</Field>
                        </div>
                        <p className={`text-xs ${muted}`}>The hostname is each VM's name. {t.ci_pass_set ? 'The template has a cloud-init password set; the clones inherit it.' : ''}</p>
                      </>
                    )}
                  </div>
                ) : <p className={`text-sm ${muted}`}>Cloud-init settings need a template with a cloud-init drive.</p>}
              </Section>

              <Section id="size" title="Size" hint={`The template: ${t.cores} cores, ${t.memory} MiB, ${t.disks.map((d) => `${d.slot} ${formatBytes(d.size)}`).join(', ')}. Empty: as the template.`}>
                <div className="grid gap-4 sm:grid-cols-4">
                  <Field id="dep-cores" label="Cores" error={fieldError('dep-cores')}>{(a) => <NumberInput {...a} value={form.cores} onChange={(cores) => set({ cores })} placeholder={String(t.cores)} />}</Field>
                  <Field id="dep-memory" label="Memory (MiB)" error={fieldError('dep-memory')}>{(a) => <NumberInput {...a} value={form.memory} onChange={(memory) => set({ memory })} placeholder={String(t.memory)} />}</Field>
                  <Field id="dep-grow-disk" label="Grow disk"><Select id="dep-grow-disk" value={form.growDisk} onChange={(growDisk) => set({ growDisk })} options={t.disks.map((d) => d.slot)} /></Field>
                  <Field id="dep-grow" label="By (GiB)" error={fieldError('dep-grow')}>{(a) => <NumberInput {...a} value={form.growGb} onChange={(growGb) => set({ growGb })} placeholder="0" />}</Field>
                </div>
              </Section>

              <Section id="after" title="HA and start">
                <Check checked={form.haOn} onChange={(haOn) => set({ haOn })} testid="dep-ha" hint="Adds each VM as an HA resource; then it starts through HA (requested state started).">Make them HA-managed</Check>
                {form.haOn && (
                  <Field id="dep-ha-rule" label="Also add to the HA rule">
                    <Select id="dep-ha-rule" value={form.haRule} onChange={(haRule) => set({ haRule })} options={[{ value: '', label: 'None' }, ...haRules.map((r) => ({ value: r.rule, label: `${r.rule} · nodes ${r.nodes}` }))]} />
                  </Field>
                )}
                <Check checked={form.start_after} onChange={(start_after) => set({ start_after })} testid="dep-start">Start each VM when it is ready</Check>
              </Section>

              <Section id="summary" title="Summary" hint="The API's plan: what each new VM gets, and where.">
                <ErrorList errors={out.errors} ref={errorsRef} />
                {out.body && plan.plan && (
                  <div className="space-y-3" data-testid="deploy-summary">
                    <div className="overflow-x-auto" data-scroll-region="x">
                      <table className="w-full text-left text-sm">
                        <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1 pr-4">VM ID</th><th className="py-1 pr-4">Name</th><th className="py-1 pr-4">Node</th><th className="py-1 pr-4">Address</th><th className="py-1">Why this node</th></tr></thead>
                        <tbody>
                          {plan.plan.vms.map((v) => (
                            <tr key={v.vmid} className="border-t border-slate-100 dark:border-white/[0.06]" data-testid="summary-vm">
                              <td className="py-1.5 pr-4 font-mono tabular-nums">{v.vmid}</td><td className="py-1.5 pr-4 font-mono">{v.name}</td><td className="py-1.5 pr-4 font-mono">{v.node}</td>
                              <td className="py-1.5 pr-4 font-mono text-xs">{v.ipconfig0 ?? '—'}</td><td className={`py-1.5 text-xs ${muted}`}>{v.placement.why}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="text-sm">Steps per VM: {plan.plan.steps.join(' → ')}. {plan.plan.vms.length > 1 ? 'The clones run one at a time (Proxmox locks the template while it is cloned).' : ''}</p>
                    <Warnings list={plan.plan.warnings} />
                    <details className="text-sm">
                      <summary className={`cursor-pointer ${focusRing}`}>The Proxmox calls</summary>
                      <ol className="mt-2 space-y-1 font-mono text-xs" data-testid="deploy-calls">
                        {plan.plan.calls.flat().map((c, i) => <li key={i} className="break-all">{c.method} {c.path} {Object.entries(c.params).map(([k, v]) => `${k}=${k === 'sshkeys' ? '(keys)' : v}`).join(' ')}</li>)}
                      </ol>
                    </details>
                    {plan.plan.vms[0] && <Placement placement={plan.plan.vms[0].placement} />}
                  </div>
                )}
                {submitError && <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="deploy-error">{String(submitError.message ?? submitError)}</p>}
                <GatedButton className={btnPrimary} testid="deploy-submit" label="Deploy" live reasonRef={reasonRef}
                  reason={block?.reason ?? null} reasonTone={block?.tone} busy={!!block?.busy} data-block={block?.kind ?? (busy ? 'busy' : undefined)}
                  tip="Starts the deploy job." onClick={submit} onBlockedClick={showProblem}>
                  {!(block?.busy && gate.allowed) && <Rocket aria-hidden="true" className="h-4 w-4" />}{busy ? 'Deploying…' : `Deploy ${out.body?.count ?? ''}`.trim()}
                </GatedButton>
              </Section>
            </>
          )}
        </form>
      </div>
    </div>
  )
}
