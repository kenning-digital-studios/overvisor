// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01: New VM and New template. One scrolling page (not a stepper): General, OS, System, Disks, CPU, Memory,
// Network, then the Summary with the exact config the API will send, then Create. The API plans the request as it is
// typed (POST /vms/plan: the same function the create route runs), so the summary is what Proxmox gets.
import { ChevronRight, LayoutTemplate, Plus } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useOutletContext } from '../lib/router'
import { GatedButton, focusFirstProblem, focusProblem, useWriteGate } from '../components/Gated'
import { Check, ErrorList, Field, JumpList, NumberInput, Section, Select, planBlock } from '../components/prov/Form'
import { IsoPicker, NewDiskList, NewNicList } from '../components/hw'
import Placement from '../components/prov/Placement'
import { Loading, PageError, btnPrimary, focusRing, input, muted } from '../components/ui'
import { IS_LIVE, getCpuModels, ops } from '../data'
import { DEFAULT_CPU, diskStorages, initialForm, ostypeFromIso, toCreateBody, virtioIsoFor, virtioOn, virtioPin, withOstype } from '../lib/newVm'
import { BUS_MAX, OSTYPES, VIRTIO_WIN_RE, isWindows } from '../lib/prov'
import { trackJob, trackTask } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { onlineNodes, useBridges, useIsos, useNextId, usePlan, usePools } from '../lib/useProv'

const SECTIONS = [
  { id: 'general', title: 'General' }, { id: 'os', title: 'OS' }, { id: 'system', title: 'System' }, { id: 'disks', title: 'Disks' },
  { id: 'cpu', title: 'CPU' }, { id: 'memory', title: 'Memory' }, { id: 'network', title: 'Network' }, { id: 'summary', title: 'Summary' },
]

/** The exact parameters, one per line, as Proxmox gets them. */
export function ParamTable({ params, testid = 'create-params' }) {
  return (
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 rounded-lg bg-slate-50 p-3 font-mono text-xs ring-1 ring-slate-200 dark:bg-well dark:ring-white/10" data-testid={testid}>
      {Object.entries(params).map(([k, v]) => (
        <div key={k} className="contents"><dt className={muted}>{k}</dt><dd className="break-all" data-param={k}>{String(v)}</dd></div>
      ))}
    </dl>
  )
}

export function Warnings({ list }) {
  if (!list?.length) return null
  return (
    <ul className="space-y-1 rounded-lg bg-amber-50 p-3 text-sm text-amber-950 ring-1 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-200 dark:ring-amber-400/30" data-testid="plan-warnings">
      {list.map((w) => <li key={w}>{w}</li>)}
    </ul>
  )
}

export default function NewVm({ mode = 'vm' }) {
  const fleet = useOutletContext()
  if (!IS_LIVE) {
    return (
      <div className="space-y-2">
        <h1 className="text-xl font-semibold">{mode === 'template' ? 'New template' : 'New VM'}</h1>
        <p className={muted}>Prototype data: there is no cluster to create a VM on. This page works in the live console.</p>
      </div>
    )
  }
  if (fleet.error) return <PageError error={fleet.error} />
  if (!fleet.data) return <Loading />
  return <NewVmForm key={mode} mode={mode} fleet={fleet.data} />
}

function NewVmForm({ mode, fleet }) {
  const navigate = useNavigate()
  const gate = useWriteGate()
  const nodes = useMemo(() => onlineNodes(fleet), [fleet])
  const bridges = useBridges(nodes)
  const isos = useIsos(fleet)
  const pools = usePools()
  const nextId = useNextId()
  const [form, setForm] = useState(null)
  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState(null)
  const [showAll, setShowAll] = useState(false)
  const formRef = useRef(null)
  const errorsRef = useRef(null)
  const reasonRef = useRef(null)
  const storages = useMemo(() => diskStorages(fleet, form?.node ?? 'auto'), [fleet, form?.node])
  // VM-01's bridge rows: the chosen node's, or (auto) every bridge some node has.
  const bridgeRows = useMemo(() => {
    if (!bridges.data) return []
    if (!form || form.node === 'auto') return bridges.data.rows
    return bridges.data.byNode[form.node] ?? []
  }, [bridges.data, form?.node])
  // CPU models from VM-01's capabilities read (the chosen node, or the first online one); the create route takes
  // model names only (no custom- models), so those are left out.
  const cpuNode = form && form.node !== 'auto' ? form.node : nodes[0]
  const cpuModels = useAsync(() => (cpuNode ? getCpuModels(cpuNode) : Promise.resolve([])), [cpuNode])
  const cpuOptions = useMemo(() => {
    const names = (cpuModels.data ?? []).map((m) => m.name).filter((n) => typeof n === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.+-]{0,39}$/.test(n))
    return [...new Set([DEFAULT_CPU, ...(form?.cpu ? [form.cpu] : []), ...names])]
  }, [cpuModels.data, form?.cpu])

  useEffect(() => {
    if (!form && bridges.data) setForm(initialForm(mode, { storages: diskStorages(fleet, 'auto'), bridges: bridges.data.rows }))
  }, [form, bridges.data, mode, fleet])

  // PROV-02: the virtio-win ISO the target node reaches, for the drivers CD.
  const virtioFound = form ? virtioIsoFor(isos.data, form.node, form.iso, nodes) : ''
  const virtioPinned = form && virtioOn(form) ? virtioPin(isos.data, form.node, form.iso, form.virtioIso || virtioFound, nodes) : null
  const ctx = useMemo(() => ({
    names: new Set(fleet.guests.map((g) => String(g.name ?? '').toLowerCase())),
    usedIds: new Set(fleet.guests.map((g) => g.vmid)),
    storages, bridges: bridgeRows, virtioIso: virtioFound,
  }), [fleet, storages, bridgeRows, virtioFound])
  const { body, errors } = form ? toCreateBody(form, mode, ctx) : { body: null, errors: [] }
  const plan = usePlan(ops.planCreate, gate.allowed ? body : null)

  if (bridges.error) return <PageError error={bridges.error} />
  if (!form) return <Loading />

  const set = (patch) => setForm((f) => ({ ...f, ...patch }))
  const fieldError = (id) => errors.find((e) => e.field === id)?.msg?.replace(/^[^:]+: /, '')
  const title = mode === 'template' ? 'New template' : 'New VM'
  const isoStorages = new Set((isos.data ?? []).map((i) => i.storage))
  const build = mode === 'template' && !form.convertNow  // PROV-02: a VM to install first
  const virtioChoices = (isos.data ?? []).filter((i) => VIRTIO_WIN_RE.test(i.volid) && (form.node === 'auto' || i.nodes.includes(form.node)))

  const label = build ? 'Create build VM' : mode === 'template' ? 'Create template' : 'Create VM'
  const block = planBlock({ busy, busyText: 'Creating…', errors, plan })
  // UI-03: a blocked Create is never silent. Errors: focus the first field with one (or the list); planning or a
  // refused plan or no write permission: focus the reason at the button, which says which.
  const showProblem = () => {
    if (errors.length) focusFirstProblem({ errors, root: formRef.current, fallback: errorsRef.current })
    else focusProblem(reasonRef.current)
  }

  const submit = async () => {
    if (!gate.allowed || block) { showProblem(); return }
    setBusy(true)
    setSubmitError(null)
    try {
      const out = await ops.createVm(body)
      if (out.job) {
        trackJob(out.job, { title: `Create template ${body.name}`, chains: [{ vmid: out.vmid, name: body.name, node: out.node, status: 'running', steps: [{ key: 'create', label: `Create VM ${out.vmid}`, status: 'running' }, { key: 'template', label: 'Convert to template', status: 'pending' }] }] })
        navigate(`/jobs/${out.job}`)
      } else {
        trackTask(out, { label: `Create ${body.name}`, target: `VM ${out.vmid} on ${out.node}`, vmid: out.vmid })
        toast(out.template_build
          ? { tone: 'info', title: `Creating ${body.name} (VM ${out.vmid}) on ${out.node} to build a template`, body: 'Install the OS, generalise it, then More → Convert to template. Its page lists the steps.' }
          : { tone: 'info', title: `Creating ${body.name} (VM ${out.vmid}) on ${out.node}`, body: out.placement?.auto ? out.placement.why : undefined })
        navigate(`/guests/${out.vmid}`)
      }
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
        <span aria-current="page">{title}</span>
      </nav>
      <header className="space-y-1">
        <h1 className="flex items-center gap-2 text-2xl font-semibold">
          {mode === 'template' ? <LayoutTemplate aria-hidden="true" className="h-6 w-6" /> : <Plus aria-hidden="true" className="h-6 w-6" />}{title}
        </h1>
        <p className={muted}>{mode === 'template'
          ? (build
            ? 'Creates a VM to build the template in, tagged template-build: install the OS, generalise it (Windows: sysprep; Linux: cloud-init clean), then More → Convert to template. A template never runs, so it is not converted now.'
            : 'Creates the VM, then converts it to a template: two Proxmox tasks, one entry in the task tray.')
          : 'Creates the VM from an installer ISO. To clone a prepared image instead, deploy from a template.'}</p>
        {!gate.allowed && <p className="text-sm text-amber-900 dark:text-amber-200" data-testid="gate-reason">You can look, not create: {gate.reason}.</p>}
      </header>

      <div className="grid gap-6 lg:grid-cols-[10rem_minmax(0,1fr)]">
        <JumpList items={SECTIONS} />
        <form ref={formRef} className="min-w-0 space-y-6" onSubmit={(e) => { e.preventDefault(); submit() }} noValidate data-testid="new-vm-form">
          <Section id="general" title="General" hint="Where it runs and what it is called.">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="vm-node" label="Node" hint={form.node === 'auto' ? 'The node with the most free memory that has the chosen storages and bridges.' : undefined}>
                <Select id="vm-node" value={form.node} onChange={(node) => set({ node })} testid="vm-node-select"
                  options={[{ value: 'auto', label: 'Auto (most free memory)' }, ...nodes.map((n) => ({ value: n, label: n }))]} />
              </Field>
              <Field id="vm-id" label="VM ID" error={fieldError('vm-id')} hint={`Empty: the next free ID${nextId.data ? ` (${nextId.data})` : ''}.`}>
                {(a) => <NumberInput {...a} value={form.vmid} onChange={(vmid) => set({ vmid })} placeholder={nextId.data ? String(nextId.data) : 'next free'} testid="vm-id" />}
              </Field>
              <Field id="vm-name" label="Name" error={fieldError('vm-name')} hint="A DNS label; it is the guest's hostname too.">
                {(a) => <input {...a} value={form.name} onChange={(e) => set({ name: e.target.value })} maxLength={63} autoComplete="off" spellCheck={false} className={`w-full font-mono ${input}`} data-testid="vm-name" />}
              </Field>
              <Field id="vm-tags" label="Tags" error={fieldError('vm-tags')} hint="Space-separated.">
                {(a) => <input {...a} value={form.tags} onChange={(e) => set({ tags: e.target.value })} className={`w-full ${input}`} data-testid="vm-tags" />}
              </Field>
              <Field id="vm-pool" label="Pool" error={fieldError('vm-pool')} hint={pools.error ? 'Pools could not be read' : undefined}>
                <Select id="vm-pool" value={form.pool} onChange={(pool) => set({ pool })} options={[{ value: '', label: 'None' }, ...(pools.data ?? []).map((p) => ({ value: p.poolid, label: p.comment ? `${p.poolid} · ${p.comment}` : p.poolid }))]} />
              </Field>
              <Field id="vm-desc" label="Notes" error={fieldError('vm-desc')} className="sm:col-span-2">
                {(a) => <textarea {...a} value={form.description} onChange={(e) => set({ description: e.target.value })} rows={2} maxLength={8192} className={`w-full ${input}`} />}
              </Field>
            </div>
          </Section>

          <Section id="os" title="OS" hint="The installer and the guest's OS type (it sets the defaults below).">
            <Field id="vm-iso" label={mode === 'template' ? 'ISO (optional)' : 'ISO'} error={fieldError('vm-iso')}>
              <IsoPicker id="vm-iso" isos={isos.data} loading={isos.loading} error={isos.error} value={form.iso} optional={mode === 'template'}
                onChange={(iso) => setForm((f) => {
                  const guess = !f.ostypeTouched && ostypeFromIso(iso)
                  return guess ? withOstype({ ...f, iso }, guess, false) : { ...f, iso }
                })} />
            </Field>
            <Field id="vm-ostype" label="OS type" hint={isWindows(form.ostype) ? 'Windows: OVMF (UEFI) with an EFI disk and a TPM 2.0, as Windows 11 and Server 2025 need. Setup sees a SCSI or VirtIO disk only with the VirtIO drivers (the virtio-win ISO); a SATA disk needs none.' : 'Linux and others: SeaBIOS.'}>
              <Select id="vm-ostype" value={form.ostype} onChange={(o) => setForm((f) => withOstype(f, o))} testid="vm-ostype"
                options={OSTYPES.map((o) => ({ value: o.id, label: o.label }))} />
            </Field>
            {isoStorages.size > 0 && <p className={`text-xs ${muted}`}>Searched: {[...isoStorages].join(', ')}.</p>}
            <div className="space-y-2" data-testid="vm-virtio">
              <Check checked={virtioOn(form)} onChange={(on) => set({ virtioOn: on })} testid="vm-virtio-on"
                hint={virtioOn(form) && !(form.virtioIso || virtioFound) ? `No virtio-win*.iso on an ISO storage of ${form.node === 'auto' ? 'the nodes' : form.node}: upload one (Storage → ISO images).` : 'A second CD drive (ide0) with the virtio-win ISO: Windows setup needs it for VirtIO SCSI disks and VirtIO network cards. Not in the boot order. On for Windows.'}>
                VirtIO drivers CD
              </Check>
              {virtioOn(form) && virtioChoices.length > 0 && (
                <Field id="vm-virtio" label="Drivers ISO" error={fieldError('vm-virtio')}>
                  <Select id="vm-virtio" value={form.virtioIso || virtioFound} onChange={(virtioIso) => set({ virtioIso })} testid="vm-virtio-iso"
                    options={virtioChoices.map((i) => ({ value: i.volid, label: `${i.name} · ${i.storage}` }))} />
                </Field>
              )}
              {virtioPinned && <p className="text-sm text-amber-900 dark:text-amber-200" data-testid="vm-virtio-pin">{virtioPinned.length ? `This drivers ISO is only on ${virtioPinned.join(', ')} (a node-local storage): the VM will be placed on ${virtioPinned.length === 1 ? virtioPinned[0] : 'one of them'}. Put a virtio-win ISO on a shared ISO storage to keep Auto free.` : 'This drivers ISO is not on the nodes that have the install ISO: no node has both.'}</p>}
              {virtioOn(form) && !virtioChoices.length && fieldError('vm-virtio') && <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="vm-virtio-error">{fieldError('vm-virtio')}</p>}
            </div>
          </Section>

          <Section id="system" title="System" hint="Machine, firmware, SCSI controller, guest agent.">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field id="vm-machine" label="Machine"><Select id="vm-machine" value={form.machine} onChange={(machine) => set({ machine })} options={[{ value: 'q35', label: 'q35 (PCIe; the default)' }, { value: 'pc', label: 'i440fx (legacy)' }]} /></Field>
              <Field id="vm-bios" label="Firmware"><Select id="vm-bios" value={form.bios} onChange={(bios) => set({ bios, efi: bios === 'ovmf' ? form.efi || true : false })} testid="vm-bios" options={[{ value: 'seabios', label: 'SeaBIOS (legacy BIOS)' }, { value: 'ovmf', label: 'OVMF (UEFI)' }]} /></Field>
              <Field id="vm-scsihw" label="SCSI controller" hint="virtio-scsi-single gives each disk its own I/O thread.">
                <Select id="vm-scsihw" value={form.scsihw} onChange={(scsihw) => set({ scsihw })} options={['virtio-scsi-single', 'virtio-scsi-pci', 'lsi', 'megasas', 'pvscsi']} />
              </Field>
              <div className="space-y-3 pt-1">
                <Check checked={form.agent} onChange={(agent) => set({ agent })} hint="Install qemu-guest-agent in the guest: clean shutdowns, IP addresses, fs freeze for backups.">QEMU guest agent</Check>
                {form.bios === 'ovmf' && (
                  <Check checked={form.efi} onChange={(efi) => set({ efi })} testid="vm-efi" hint="Keeps UEFI settings (boot order, Secure Boot keys) across starts. Microsoft keys pre-enrolled.">EFI disk</Check>
                )}
                <Check checked={form.tpm} onChange={(tpm) => set({ tpm })} testid="vm-tpm" hint="TPM 2.0 state disk (Windows 11, BitLocker).">TPM</Check>
              </div>
              {(form.bios === 'ovmf' && form.efi) || form.tpm ? (
                <div className="grid gap-4 sm:col-span-2 sm:grid-cols-2">
                  {form.bios === 'ovmf' && form.efi && <Field id="vm-efi-storage" label="EFI disk storage"><Select id="vm-efi-storage" value={form.efiStorage} onChange={(efiStorage) => set({ efiStorage })} options={storages.map((s) => s.storage)} /></Field>}
                  {form.tpm && <Field id="vm-tpm-storage" label="TPM storage"><Select id="vm-tpm-storage" value={form.tpmStorage} onChange={(tpmStorage) => set({ tpmStorage })} options={storages.map((s) => s.storage)} /></Field>}
                </div>
              ) : null}
            </div>
          </Section>

          <Section id="disks" title="Disks" hint="Discard is on for thin storages; IO thread on.">
            <NewDiskList disks={form.disks} onChange={(disks) => set({ disks })} storages={storages}
              note={`Bus limits: ${Object.entries(BUS_MAX).map(([b, n]) => `${b} ${n}`).join(', ')}. With an ISO, ide2 is the CD-ROM.${form.node === 'auto' ? ' Free space is the least on any node that has the storage.' : ''}`} />
          </Section>

          <Section id="cpu" title="CPU">
            <div className="grid gap-4 sm:grid-cols-3">
              <Field id="vm-cores" label="Cores" error={fieldError('vm-cores')}>{(a) => <NumberInput {...a} value={form.cores} onChange={(cores) => set({ cores })} testid="vm-cores" />}</Field>
              <Field id="vm-sockets" label="Sockets" error={fieldError('vm-sockets')}>{(a) => <NumberInput {...a} value={form.sockets} onChange={(sockets) => set({ sockets })} />}</Field>
              <Field id="vm-cpu" label="Type" hint="x86-64-v2-AES runs on every node; host is fastest but ties live migration to identical CPUs.">
                <Select id="vm-cpu" value={form.cpu} onChange={(cpu) => set({ cpu })} options={cpuOptions} />
              </Field>
            </div>
          </Section>

          <Section id="memory" title="Memory">
            <div className="grid gap-4 sm:grid-cols-3">
              <Field id="vm-memory" label="Memory (MiB)" error={fieldError('vm-memory')} hint={/^\d+$/.test(form.memory) ? `${(Number(form.memory) / 1024).toFixed(1)} GiB` : undefined}>
                {(a) => <NumberInput {...a} value={form.memory} onChange={(memory) => set({ memory })} testid="vm-memory" />}
              </Field>
              <div className="pt-6"><Check checked={form.balloonOn} onChange={(balloonOn) => set({ balloonOn })} hint="Let the host take memory back down to a minimum.">Ballooning</Check></div>
              {form.balloonOn && <Field id="vm-balloon" label="Minimum (MiB)" error={fieldError('vm-balloon')}>{(a) => <NumberInput {...a} value={form.balloon} onChange={(balloon) => set({ balloon })} />}</Field>}
            </div>
          </Section>

          <Section id="network" title="Network" hint="A VirtIO NIC on the usual bridge.">
            <NewNicList nets={form.nets} onChange={(nets) => set({ nets })} bridges={bridgeRows} />
          </Section>

          <Section id="summary" title="Summary" hint="Exactly what Overvisor will send to Proxmox (POST nodes/{node}/qemu).">
            <ErrorList errors={errors} ref={errorsRef} />
            {body && plan.plan && (
              <div className="space-y-3" data-testid="create-summary">
                <p className="text-sm">VM <span className="font-semibold font-mono tabular-nums" data-testid="summary-vmid">{plan.plan.vmid}</span> <span className="font-semibold">{body.name}</span> on <span className="font-semibold" data-testid="summary-node">{plan.plan.node}</span>
                  {mode === 'template' ? (build ? ', tagged template-build: install and generalise it, then More → Convert to template' : ', then converted to a template') : body.start_after ? ', started when created' : ''}.</p>
                <Placement placement={plan.plan.placement} compact={!showAll} />
                {plan.plan.placement.auto && <button type="button" className={`text-sm text-cobalt underline underline-offset-2 dark:text-cobalt-pale ${focusRing}`} onClick={() => setShowAll((v) => !v)}>{showAll ? 'Hide the other nodes' : 'Show every node'}</button>}
                <Warnings list={plan.plan.warnings} />
                <ParamTable params={plan.plan.params} />
              </div>
            )}
            {mode === 'vm' && <Check checked={form.start_after} onChange={(start_after) => set({ start_after })} testid="vm-start-after">Start it when it is created</Check>}
            {mode === 'template' && (
              <Check checked={form.convertNow} onChange={(convertNow) => set({ convertNow })} testid="vm-convert-now"
                hint={form.convertNow ? 'Warning: a template never runs. New disks are blank, so nothing can be installed on them once it is converted; the only way back is a full clone (or Convert to VM on LVM thick).' : 'Leave this off to install the OS first.'}>
                Convert immediately (disk already prepared)
              </Check>
            )}
            {submitError && <p role="alert" className="text-sm text-rose-800 dark:text-rose-300" data-testid="create-error">{String(submitError.message ?? submitError)}</p>}
            <div className="flex flex-wrap items-start gap-3">
              <GatedButton className={btnPrimary} testid="create-submit" label={label} live reasonRef={reasonRef}
                reason={block?.reason ?? null} reasonTone={block?.tone} busy={!!block?.busy} data-block={block?.kind ?? (busy ? 'busy' : undefined)}
                tip={build ? 'Creates the VM to install; convert it when it is ready.' : mode === 'template' ? 'Creates the VM, then converts it to a template.' : 'Creates the VM.'} onClick={submit} onBlockedClick={showProblem}
                beside={<Link to="/guests" className={`self-start py-1.5 text-sm ${muted} underline underline-offset-2 ${focusRing}`}>Cancel</Link>}>
                {!(block?.busy && gate.allowed) && (mode === 'template' ? <LayoutTemplate aria-hidden="true" className="h-4 w-4" /> : <Plus aria-hidden="true" className="h-4 w-4" />)}
                {busy ? 'Creating…' : label}
              </GatedButton>
            </div>
          </Section>
        </form>
      </div>
    </div>
  )
}
