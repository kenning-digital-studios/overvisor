// SPDX-License-Identifier: AGPL-3.0-or-later
// OPS-01 sections of the VM page: HA (§3) and backups with restore (§4, §5).
import { ShieldCheck, ShieldOff, ShieldPlus } from 'lucide-react'
import { useEffect, useId, useMemo, useState } from 'react'
import { Link } from '../lib/router'
import { IS_LIVE, ops } from '../data'
import { guestWord } from '../lib/ct'
import { currentCluster } from '../lib/cluster'
import { alongOf, isCtBackup } from '../lib/ctActions'
import { trackTask } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { invalidate } from '../lib/invalidate'
import { useAsync } from '../lib/useAsync'
import { useMay } from '../lib/useMay'
import { lacks } from '../lib/may'
import { useMe } from '../lib/session'
import { formatBytes } from '../lib/format'
import { formatTimestamp } from '../lib/time'
import { confirmMatches } from '../lib/confirm'
import ConfirmDialog, { ConfirmForm } from './ConfirmDialog'
import { CtRestoreForm } from './ct/CtForms'
import CtMigrateDialog, { haMoveToast } from './ct/CtMigrateDialog'
import { HaConfirmDialog, HaRestartNote, useHaRestart } from './ct/HaRestart'
import Dialog from './Dialog'
import { SlotFooter } from './FooterSlot'
import { GatedButton, SubmitButton, focusProblem, useWriteGate } from './Gated'
import Menu from './Menu'
import { UnreadBackups } from './PveSignin'
import { usePanel, usePanelUp } from './SidePanel'
import { btnNeutral, btnPrimary, input, muted } from './ui'

export const HA_STATES = [
  { id: 'started', label: 'Started', help: 'HA keeps it running, and restarts or moves it when its node fails.' },
  { id: 'stopped', label: 'Stopped', help: 'HA keeps it stopped (and still moves it if its node fails).' },
  { id: 'disabled', label: 'Disabled', help: 'HA stops it and leaves it alone; it does not move on a node failure.' },
  { id: 'ignored', label: 'Ignored', help: 'HA leaves it entirely alone (as if not HA-managed), but keeps its settings.' },
]

/** BAL-01: may Proxmox's automatic rebalancing move it? HA's `auto-rebalance` (default 1: yes). */
export const autoRebalanceOf = (svc) => {
  const v = svc?.['auto-rebalance'] ?? svc?.auto_rebalance
  return !(v === 0 || v === '0' || v === false)
}

/** "Requested state" for a service: Proxmox's request_state, with "enabled" being its old name for started. */
export const requestedOf = (svc) => (svc?.request_state === 'enabled' ? 'started' : svc?.request_state ?? null)

/** The rules that name a resource. */
export const rulesFor = (rules, sid) => (rules ?? []).filter((r) => String(r.resources ?? '').split(',').includes(sid))

/** A plain description of a rule. */
export function describeRule(r) {
  const res = String(r.resources ?? '').split(',').filter(Boolean)
  if (r.type === 'node-affinity') {
    const nodes = String(r.nodes ?? '').split(',').filter(Boolean).map((n) => { const [name, pri] = n.split(':'); return pri ? `${name} (priority ${pri})` : name })
    return `${res.join(', ')} ${r.affinity === 'negative' ? 'avoid' : r.strict ? 'only on' : 'prefer'} ${nodes.join(', ')}`
  }
  return `${res.join(', ')} ${r.affinity === 'negative' ? 'apart (on different nodes)' : 'together (on the same node)'}`
}

function done(what) {
  toast({ tone: 'ok', title: what })
  invalidate({})
}

/** HA on the VM page: state, requested state, rules naming it; add, change, move, remove. `ctWhy`: why a container's HA cannot be changed. */
export function VmHa({ vm, fleet, ctWhy = null }) {
  const sid = `${vm.kind}:${vm.vmid}`
  const svc = fleet.haStatus.find((h) => h.type === 'service' && h.sid === sid)
  const rules = rulesFor(fleet.haRules, sid)
  const [dialog, setDialog] = useState(null)
  const nodes = fleet.nodes.filter((n) => n.status === 'online' && n.node !== (svc?.node ?? vm.node)).map((n) => n.node)
  const panel = usePanel()
  const gate = useWriteGate()
  const may = useMay(gate.allowed ? 'cluster' : null)
  const canChange = ctWhy ?? lacks(may, 'cluster', 'ha')
  // UI-03: one visible reason for the whole row of HA buttons (each points at it), not one under each
  const shared = !gate.allowed ? gate.reason : canChange
  return (
    <section aria-labelledby="ha-h" className="space-y-3" data-testid="vm-ha-section">
      <div className="flex flex-wrap items-center gap-2">
        {/* In the side panel its title already names the section ("High availability · erp1"): a status line, not a
            second heading */}
        {panel
          ? <p id="ha-h" className={`mr-auto text-xs font-semibold uppercase tracking-wide ${muted}`}>{svc ? 'HA-managed' : 'Not HA-managed'}</p>
          : <h2 id="ha-h" className={`mr-auto text-xs font-semibold uppercase tracking-wide ${muted}`}>{svc ? 'HA-managed' : 'Not HA-managed'}</h2>}
        {svc ? (
          <>
            <GatedButton className={btnNeutral} testid="ha-change" reason={canChange} reasonAt={svc && shared ? 'ha-why' : null} onClick={() => setDialog('change')} label="Change HA settings">
              <ShieldCheck aria-hidden="true" className="h-4 w-4" />Change
            </GatedButton>
            <GatedButton className={btnNeutral} testid="ha-migrate" reason={canChange ?? (nodes.length ? null : 'no other online node')} reasonAt={svc && shared ? 'ha-why' : null} onClick={() => setDialog('migrate')} label="Move through HA"
              tip={vm.kind === 'ct' ? 'Asks the HA manager to move it: a running container is shut down, moved and started again. HA rules still apply.' : 'Asks the HA manager to move it (online migration if it runs); HA rules still apply.'}>
              Move through HA
            </GatedButton>
            <GatedButton className={btnNeutral} testid="ha-remove" reason={canChange} reasonAt={svc && shared ? 'ha-why' : null} onClick={() => setDialog('remove')} label="Remove from HA">
              <ShieldOff aria-hidden="true" className="h-4 w-4" />Remove
            </GatedButton>
            {shared && <p id="ha-why" className={`basis-full text-right text-xs ${muted}`} data-testid="ha-why">{shared}</p>}
          </>
        ) : (
          <GatedButton className={btnPrimary} testid="ha-add" reason={canChange ?? (fleet.guests.find((g) => g.vmid === vm.vmid)?.template ? 'templates cannot be HA-managed' : null)} onClick={() => setDialog('add')} label="Add to HA">
            <ShieldPlus aria-hidden="true" className="h-4 w-4" />Add to HA
          </GatedButton>
        )}
      </div>
      {svc ? (
        <dl className="grid grid-cols-2 gap-3 text-sm">
          <div><dt className={`text-xs uppercase ${muted}`}>State</dt><dd data-testid="ha-state">{svc.state}</dd></div>
          <div><dt className={`text-xs uppercase ${muted}`}>Requested</dt><dd>{requestedOf(svc)}</dd></div>
          <div><dt className={`text-xs uppercase ${muted}`}>Node</dt><dd>{svc.node}</dd></div>
          <div><dt className={`text-xs uppercase ${muted}`}>Restarts / relocations</dt><dd>{svc.max_restart ?? 1} / {svc.max_relocate ?? 1}</dd></div>
          <div className="col-span-2"><dt className={`text-xs uppercase ${muted}`}>Automatic rebalancing</dt>
            <dd data-testid="ha-auto-rebalance">{autoRebalanceOf(svc) ? `May be moved by Proxmox CRS when it rebalances${vm.kind === 'ct' ? '; a running container restarts' : ''}` : 'Kept out of automatic rebalancing (CRS does not move it, nor guests it has a positive affinity with)'}</dd></div>
        </dl>
      ) : <p className={`text-sm ${muted}`}>Not HA-managed: if {vm.node} fails, nothing restarts this {vm.kind === 'ct' ? 'container' : 'VM'} elsewhere.</p>}
      {rules.length > 0 && (
        <div>
          <h3 className={`text-xs font-medium uppercase ${muted}`}>Rules</h3>
          <ul className="mt-1 space-y-1 text-sm" data-testid="ha-rules-for-vm">
            {rules.map((r) => <li key={r.rule}><Link to={`/ha#rule-${r.rule}`} className="font-mono underline-offset-2 hover:underline">{r.rule}</Link> {describeRule(r)}{r.disable ? ' (disabled)' : ''}</li>)}
          </ul>
        </div>
      )}
      {dialog === 'add' && <HaResourceDialog sid={sid} vm={vm} onClose={() => setDialog(null)} />}
      {dialog === 'change' && <HaResourceDialog sid={sid} vm={vm} svc={svc} onClose={() => setDialog(null)} />}
      {dialog === 'migrate' && <HaMoveDialog sid={sid} vm={vm} nodes={nodes} fleet={fleet} onClose={() => setDialog(null)} />}
      {dialog === 'remove' && (
        <HaConfirmDialog title={`Remove ${vm.name} from HA?`} confirmLabel="Remove from HA" testid="ha-remove-dialog"
          summary={<p>HA stops watching {vm.name}: it keeps running or stays stopped as it is now, but nothing restarts it if {svc?.node ?? vm.node} fails. Rules naming it lose it too.</p>}
          onConfirm={async (ack) => { await ops.haRemove(sid, { purge: true, ...ack }); done(`Removed ${vm.name} from HA`) }} onClose={() => setDialog(null)} />
      )}
      {panel && <SlotFooter><button type="button" className={btnNeutral} onClick={panel.close} data-testid="panel-done">Close</button></SlotFooter>}
    </section>
  )
}

/**
 * Add a VM to HA (with `choices`: pick which), or change its HA settings. BAL-01 review F1: a change starts from the
 * HA config as it is now (GET /cluster/ha/resources, read when the dialog opens) and sends only the fields the user
 * changed, plus that config's digest, so a stale page cannot re-send another option or undo a concurrent change.
 */
export function HaResourceDialog(props) {
  const { sid, svc = null } = props
  const [round, setRound] = useState(0)
  // Read once per opening (and per "Load the current values"), not on every invalidate: the form's start and its
  // digest must stay what the user saw.
  const [cfg, setCfg] = useState({ round: -1, data: null, error: null })
  const wantCfg = !!svc
  useEffect(() => {
    if (!wantCfg) return undefined
    let live = true
    const settle = (data, error = null) => live && setCfg({ round, data, error })
    ops.haResources().then((l) => settle(l.find((r) => r.sid === sid) ?? null), (e) => settle(null, e))
    return () => { live = false }
  }, [sid, round, wantCfg])
  if (svc && cfg.round !== round) return (
    <Dialog open onClose={props.onClose} title={`HA settings of ${props.vm.name}`}
      footer={<button type="button" className={btnNeutral} onClick={props.onClose}>Cancel</button>}>
      <p className={`text-sm ${muted}`} data-testid="ha-dialog-loading">Reading the current HA settings…</p>
    </Dialog>
  )
  // The live config over the page's copy. The config's `state` is the requested state (the status's `state` is the
  // current one, its request_state a copy). Re-review N1: on the pve build a change is never written without the
  // config's digest. When the read fails or the item has no digest, the form shows why with a retry and does not save;
  // only the demo data (fixtures adapter, which never writes to Proxmox) keeps the page's copy as its start.
  const start = svc ? { ...svc, ...(cfg.data ?? {}), request_state: cfg.data?.state ?? svc.request_state, digest: cfg.data?.digest ?? null } : null
  const readError = svc && IS_LIVE && !start.digest
    ? `The current HA settings of ${props.vm.name} could not be read (${cfg.error ? String(cfg.error.message ?? cfg.error) : 'the answer has no digest'}), so nothing can be saved: a change made without them could undo someone else's.`
    : null
  return <HaResourceForm key={`${sid}:${round}`} {...props} svc={start} readError={readError} onReload={() => setRound((n) => n + 1)} />
}

function HaResourceForm({ sid: sid0, vm: vm0, svc = null, onClose, choices = null, onReload, readError = null }) {
  const id = useId()
  const [picked, setPicked] = useState(vm0.vmid)
  const chosen = choices?.find((g) => g.vmid === picked)
  const vm = chosen ? { vmid: chosen.vmid, name: chosen.name, node: chosen.node, status: chosen.status, kind: chosen.type === 'lxc' ? 'ct' : 'vm' } : vm0
  const sid = chosen ? `${vm.kind}:${chosen.vmid}` : sid0
  const [state, setState] = useState(requestedOf(svc) ?? 'started')
  const [maxRestart, setMaxRestart] = useState(String(svc?.max_restart ?? 1))
  const [maxRelocate, setMaxRelocate] = useState(String(svc?.max_relocate ?? 1))
  const [failback, setFailback] = useState(svc ? svc.failback !== 0 : true)
  const autoNow = svc ? autoRebalanceOf(svc) : true  // BAL-01
  const [autoRebalance, setAutoRebalance] = useState(autoNow)
  const [comment, setComment] = useState(svc?.comment ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [blocked, setBlocked] = useState(false)  // Save was pressed while the HA settings could not be read
  const [typed, setTyped] = useState('')
  // Review L3: stopped/disabled makes HA shut a running VM down, so the API wants its name typed (like ACT-01's stop).
  // The API decides; a confirm_mismatch from it also shows the field.
  // Change: only what differs from the config the dialog started from (the API sends nothing else to Proxmox).
  const changes = svc ? haChanges(svc, { state, maxRestart, maxRelocate, failback, autoRebalance, comment }) : null
  const stopping = (state === 'stopped' || state === 'disabled') && (!svc || 'state' in changes)
  const needName = stopping && (vm.status === 'running' || error?.code === 'confirm_mismatch')
  const nameOk = !needName || confirmMatches(typed, vm.name)
  // LXC-01: a setting may let HA move a running container (this one, or one that stays with it): the API knows, and asks
  const restart = useHaRestart(false, JSON.stringify([sid, state, maxRestart, maxRelocate, failback, autoRebalance, comment]))
  const submit = async (e) => {
    e.preventDefault()
    if (!nameOk) { focusProblem(document.querySelector(`#${CSS.escape(id)} input[aria-label^="Type "]`)); return }
    if (readError) {  // re-review N1: never written without the config's digest (pve build); not silent (UI-03)
      setBlocked(true)
      focusProblem(document.querySelector(`#${CSS.escape(id)} [data-testid="ha-read-retry"]`))
      return
    }
    setBusy(true)
    setError(null)
    try {
      if (svc) {
        if (!Object.keys(changes).length) { onClose(); return }
        await restart.guard(() => ops.haUpdate(sid, { ...changes, ...(svc.digest ? { digest: svc.digest } : {}), ...(needName ? { confirm: typed } : {}), ...restart.body }))
      } else {
        // BAL-01: auto_rebalance only when it is off (Proxmox's default is on)
        await restart.guard(() => ops.haAdd({ sid, state, max_restart: Number(maxRestart), max_relocate: Number(maxRelocate), failback, ...(comment ? { comment } : {}),
          ...(autoRebalance !== autoNow ? { auto_rebalance: autoRebalance } : {}), ...(needName ? { confirm: typed } : {}), ...restart.body }))
      }
      done(svc ? `Changed HA settings of ${vm.name}` : `Added ${vm.name} to HA (${state})`)
      onClose()
    } catch (err) { setError(err) } finally { setBusy(false) }
  }
  return (
    <Dialog open onClose={onClose} title={svc ? `HA settings of ${vm.name}` : `Add ${vm.name} to HA`} labelledBy={`${id}-t`}
      footer={<><button type="button" className={btnNeutral} onClick={onClose}>Cancel</button><SubmitButton form={id} className={btnPrimary} disabled={busy} busy={busy} testid="ha-save" reason={busy || nameOk ? null : `Type ${vm.name} below to confirm.`}
        onBlocked={() => focusProblem(document.querySelector(`#${CSS.escape(id)} input[aria-label^="Type "]`))}>{busy ? 'Saving…' : svc ? 'Save' : 'Add to HA'}</SubmitButton></>}>
      <form id={id} onSubmit={submit} className="space-y-4 text-sm" data-testid="ha-resource-dialog">
        {readError && (
          <p role="alert" className="rounded-lg bg-rose-50 p-2 text-rose-900 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30" data-testid="ha-read-error">
            {blocked ? 'Not saved. ' : ''}{readError}{' '}
            <button type="button" className="font-medium underline" onClick={onReload} data-testid="ha-read-retry">Try reading them again</button>
          </p>
        )}
        {choices && (
          <label className="block space-y-1"><span className="font-medium">Guest</span>
            <select value={picked} onChange={(e) => setPicked(Number(e.target.value))} className={`w-full ${input}`} data-testid="ha-add-vm">
              {choices.map((g) => <option key={g.vmid} value={g.vmid}>{g.name} ({guestWord(g.type)} {g.vmid}, {g.node})</option>)}
            </select></label>
        )}
        <fieldset className="space-y-2">
          <legend className="font-medium">Requested state</legend>
          {HA_STATES.map((s) => (
            <label key={s.id} className="flex gap-2">
              <input type="radio" name={`${id}-state`} value={s.id} checked={state === s.id} onChange={() => setState(s.id)} data-testid={`ha-state-${s.id}`} />
              <span><span className="font-medium">{s.label}</span> <span className={muted}>{s.help}</span></span>
            </label>
          ))}
        </fieldset>
        <div className="grid grid-cols-2 gap-3">
          <label className="space-y-1"><span className="block">Restarts on the same node (0–10)</span>
            <input type="number" min={0} max={10} value={maxRestart} onChange={(e) => setMaxRestart(e.target.value)} className={`w-full ${input}`} /></label>
          <label className="space-y-1"><span className="block">Relocations to another node (0–10)</span>
            <input type="number" min={0} max={10} value={maxRelocate} onChange={(e) => setMaxRelocate(e.target.value)} className={`w-full ${input}`} /></label>
        </div>
        <label className="flex gap-2"><input type="checkbox" checked={failback} onChange={(e) => setFailback(e.target.checked)} />
          <span>Fail back: return to the preferred node (by node-affinity priority) when it comes back{vm.kind === 'ct' ? ': a running container restarts' : ''}</span></label>
        <label className="flex gap-2"><input type="checkbox" checked={autoRebalance} onChange={(e) => setAutoRebalance(e.target.checked)} data-testid="ha-auto-rebalance-input" />
          <span>May be moved by automatic rebalancing{vm.kind === 'ct' ? ': a running container restarts' : ''} <span className={`block text-xs ${muted}`}>Off: Proxmox CRS never moves it to even out load (nor guests with a positive affinity to it); HA still recovers it when its node fails.</span></span></label>
        {restart.shown && <HaRestartNote may names={restart.named} />}
        <label className="block space-y-1"><span>Comment</span>
          <input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={4096} className={`w-full ${input}`} /></label>
        {needName && (
          <label className="block space-y-1 rounded-lg bg-rose-50 p-2 text-rose-950 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30">
            <span>{vm.name} is running: HA will shut it down (and stop it hard after the timeout). Type <span className="font-mono font-semibold">{vm.name}</span> to confirm</span>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} aria-label={`Type ${vm.name} to confirm`}
              data-testid="ha-confirm" className={`block w-full font-mono ${input}`} />
          </label>
        )}
        {restart.holds(error) && <p role="alert" className="text-rose-700 dark:text-rose-300">{String(error.message ?? error)}
          {error.code === 'changed' && onReload && <>{' '}<button type="button" className="font-medium underline" onClick={onReload} data-testid="ha-reload">Load the current values</button></>}</p>}
      </form>
    </Dialog>
  )
}

/** The fields of an HA change that differ from `svc` (the config the dialog started from), as the API's body. */
export function haChanges(svc, f) {
  const out = {}
  if (f.state !== (requestedOf(svc) ?? 'started')) out.state = f.state
  if (Number(f.maxRestart) !== Number(svc.max_restart ?? 1)) out.max_restart = Number(f.maxRestart)
  if (Number(f.maxRelocate) !== Number(svc.max_relocate ?? 1)) out.max_relocate = Number(f.maxRelocate)
  if (f.failback !== (svc.failback !== 0)) out.failback = f.failback
  if (f.autoRebalance !== autoRebalanceOf(svc)) out.auto_rebalance = f.autoRebalance
  if (f.comment !== (svc.comment ?? '')) out.comment = f.comment
  return out
}

/**
 * Move an HA guest through the HA manager (migrate: live if running; relocate: stop, move, start). A container has one way
 * only: the same dialog, check and call as Migrate on its page (LXC-01), which the API hands to the HA manager.
 */
export function HaMoveDialog(props) {
  return props.vm.kind === 'ct' ? <CtMigrateDialog vm={{ ...props.vm, haManaged: true }} fleet={props.fleet} onClose={props.onClose} /> : <VmHaMoveDialog {...props} />
}

function VmHaMoveDialog({ sid, vm, nodes, fleet, onClose }) {
  const [node, setNode] = useState(nodes[0] ?? '')
  const [how, setHow] = useState('migrate')
  // LXC-01: who goes along, from the API's check of this target; a container among them restarts. While it is not known, or cannot be
  // read, nothing is said and nothing acknowledged: the API then asks (409 restart_required).
  const check = useAsync(() => (node ? ops.migrateCheck(vm.node, vm.vmid, node).then((pre) => ({ node, along: pre?.along })) : Promise.resolve(null)), [vm.node, vm.vmid, node])
  const along = alongOf(check.data?.node === node ? check.data.along : [])
  const restart = useHaRestart(along.restarting.length > 0, node)
  return (
    <ConfirmDialog title={`Move ${vm.name} through HA`} danger={false} confirmLabel={how === 'migrate' ? 'Migrate' : 'Relocate'} testid="ha-move-dialog" showError={restart.holds}
      summary={<p>The HA manager moves it and keeps it in its requested state. Rules can stop a move: then nothing happens and the blocking resources are listed.</p>}
      onConfirm={async () => {
        const r = await restart.guard(() => ops.haMove(sid, how, { node, ...restart.body }))
        haMoveToast(vm.name, node, r, fleet?.guests)
        invalidate({})
      }} onClose={onClose}>
      <label className="block space-y-1"><span>To node</span>
        <select value={node} onChange={(e) => setNode(e.target.value)} className={`w-full ${input}`} data-testid="ha-move-node">
          {nodes.map((n) => <option key={n} value={n}>{n}</option>)}
        </select></label>
      <fieldset className="flex gap-4">
        <label className="flex gap-2"><input type="radio" checked={how === 'migrate'} onChange={() => setHow('migrate')} />Migrate (online if running)</label>
        <label className="flex gap-2"><input type="radio" checked={how === 'relocate'} onChange={() => setHow('relocate')} />Relocate (stop, move, start)</label>
      </fieldset>
      {restart.shown && <HaRestartNote names={restart.named}>{along.count > 0 ? <span data-testid="moves-along">HA rules move these with it: {along.text}.</span> : null}</HaRestartNote>}
      {!restart.shown && along.count > 0 && <p data-testid="moves-along">HA rules move these with it: {along.text}.</p>}
    </ConfirmDialog>
  )
}

const kindOfBackup = (b) => (b.pbs ? 'PBS' : String(b.format ?? '').replace(/^pbs-/, '') || 'vzdump')

/**
 * The VM's backups on every backup storage its node sees, with restore (OPS-01). UI-02: a dense table for the Backups
 * tab and the Restore… panel; each row's ⋯ menu has Restore…. In the side panel the restore form (typed name for
 * an overwrite) takes the panel's place; on its own it is a dialog.
 */
export function VmBackups({ vm, fleet, onRestore = null, picking = false, ctWhy = null }) {
  const list = useAsync(() => ops.backups(vm.node, vm.vmid), [vm.node, vm.vmid])
  const data = list.own ? list.data : null  // never the previous guest's: Restore… would offer them for this one
  const [restore, setRestore] = useState(null)
  const gate = useWriteGate()
  const panel = usePanel()
  usePanelUp(!!(restore && panel), () => setRestore(null))  // "‹ Restore": back to the list; Cancel closes the panel
  const rows = data?.backups ?? []
  const ct = vm.kind === 'ct'
  // LXC-01: a list that could not be read says so; it does not say that there are no backups
  const unread = !!data?.note || data?.errors?.length > 0
  const personWhy = gate.allowed ? null : gate.reason
  // when Proxmox's guest list cannot be read, the API lists the backups of both kinds with this number
  const otherKind = (b) => (b.subtype && b.subtype !== (ct ? 'lxc' : 'qemu') ? (b.subtype === 'lxc' ? 'CT' : 'VM') : null)
  const pick = (b) => (onRestore ? onRestore(b) : setRestore(b))
  if (restore && panel) return <RestoreForm backup={restore} vm={vm} fleet={fleet} onClose={() => setRestore(null)} />
  return (
    <section aria-label="Backups" className="space-y-2" data-testid="vm-backups">
      {list.own && list.error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{String(list.error.message ?? list.error)}</p>}
      {!data && !(list.own && list.error) && <p className={`text-sm ${muted}`} role="status">Loading…</p>}
      {data && rows.length === 0 && !(ct && unread) && !data.unread?.length && <p className={`text-sm ${muted}`} data-testid="backups-empty">No backups of this {ct ? 'container' : 'VM'} on the backup storages {vm.node} sees.</p>}
      <UnreadBackups unread={data?.unread} cid={currentCluster()} />
      {data?.note && <p role="note" className="text-sm text-amber-800 dark:text-amber-300" data-testid="backups-note">{data.note}</p>}
      {data?.errors?.length > 0 && <p className={`text-sm ${muted}`}>Could not read: {data.errors.map((e) => e.storage).join(', ')}.</p>}
      {/* BKP-01: a backup made before the VM moved can be on a node this list does not read */}
      {data?.elsewhere?.length > 0 && <p className={`text-xs ${muted}`} data-testid="backups-elsewhere">Not read here: {data.elsewhere.map((e) => `${e.storage} on ${e.nodes.join(', ')}`).join('; ')}. The cluster's Backups page shows them, if it can read them.</p>}
      {picking && rows.length > 0 && <p className={`text-sm ${muted}`}>Choose the backup to restore: to a new {ct ? 'container' : 'VM'}, or over {vm.name} (stopped, its name typed).</p>}
      {rows.length > 0 && (
        <div className="relative overflow-x-auto rounded-xl bg-white ring-1 ring-slate-200 dark:bg-surface dark:ring-white/[0.08]" data-scroll-region="x">
          <table className="w-full text-left text-sm">
            <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}><tr><th className="px-3 py-1.5 font-medium">Time</th><th className="px-2 font-medium">Storage</th><th className="px-2 font-medium">Size</th>{!picking && <th className="px-2 font-medium">Notes</th>}{!picking && <th className="px-2 font-medium">State</th>}<th className="w-10 px-2"><span className="sr-only">Actions</span></th></tr></thead>
            <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
              {rows.map((b) => (
                <tr key={b.volid} data-testid="backup-row" data-volid={b.volid}>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono tabular-nums">{formatTimestamp(b.ctime)}{picking && b.notes ? <span className={`block max-w-[14rem] truncate text-xs ${muted}`}>{b.notes}</span> : null}</td>
                  {/* UI-02b: one row per snapshot of a backup location; the storages it is reachable via */}
                  <td className="px-2" data-testid="backup-via">{b.storages?.length > 1 ? <>via {b.storages.join(', ')}</> : b.storage} <span className={muted}>{kindOfBackup(b)}{otherKind(b) ? ` · of a ${otherKind(b)}` : ''}</span></td>
                  <td className="whitespace-nowrap px-2">{b.pbs && (b.size ?? 0) <= 1 ? 'Not finished' : b.size ? <span className="font-mono tabular-nums">{formatBytes(b.size)}</span> : '—'}</td>
                  {!picking && <td className="max-w-[18rem] truncate px-2">{b.notes ?? ''}</td>}
                  {!picking && <td className="px-2" data-testid="backup-state">{[b.protected ? 'protected' : null, b.verification ? `verify ${b.verification}` : null, b.encrypted ? 'encrypted' : 'not encrypted'].filter(Boolean).join(', ')}</td>}
                  <td className="px-2 py-1 text-right">
                    <Menu label={`Backup of ${formatTimestamp(b.ctime)}: actions`} iconOnly align="right" width="w-44" testid="backup-menu"
                      entries={[{ id: 'restore', label: 'Restore…', testid: 'backup-restore', reason: (otherKind(b) ? null : ctWhy) ?? personWhy, effect: otherKind(b) ? `To a new ${isCtBackup(b) ? 'container' : 'VM'}.` : `To a new ${ct ? 'container' : 'VM'}, or over this one (typed name).`, onSelect: () => pick(b) }]} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {restore && !panel && <RestoreDialog backup={restore} vm={vm} fleet={fleet} onClose={() => setRestore(null)} />}
      {panel && <SlotFooter><button type="button" className={btnNeutral} onClick={panel.close} data-testid="panel-done">Close</button></SlotFooter>}
    </section>
  )
}

/** The lowest VMID from `from` up that no guest uses (the API checks again against a fresh read). */
export function freeVmid(guests, from = 100) {
  const used = new Set(guests.map((g) => g.vmid))
  let id = from
  while (used.has(id)) id += 1
  return id
}

/**
 * Restore a backup: to a new VMID (default; unique MACs) or over the VM it came from (stopped, its name typed).
 * @param {{ backup: any, vm: { vmid: number, name: string, node: string, status: string }|null, fleet: any, onClose: () => void }} props
 */
export function RestoreDialog({ backup, vm, fleet, onClose }) {
  return (
    <Dialog open onClose={onClose} title="Restore backup" labelledBy="restore-dialog-title">
      <RestoreForm backup={backup} vm={vm} fleet={fleet} onClose={onClose} />
    </Dialog>
  )
}

/** The restore form (OPS-01): in a dialog, or in the VM page's side panel. The backup's kind decides the form and the route (LXC-01). */
export function RestoreForm(props) {
  if (isCtBackup(props.backup)) return <CtRestoreForm {...props} />
  return <VmRestoreForm {...props} vm={props.vm?.kind === 'ct' ? null : props.vm} backup={props.vm?.kind === 'ct' ? { ...props.backup, node: props.backup.node ?? props.vm.node } : props.backup} />
}

function VmRestoreForm({ backup, vm, fleet, onClose, cancelLabel = 'Cancel' }) {
  const { me } = useMe()
  const node = vm?.node ?? backup.node
  const storages = useMemo(() => fleet.storageConfig.filter((s) => String(s.content ?? '').split(',').includes('images') && !s.disable
    && (!s.nodes || String(s.nodes).split(',').includes(node))).map((s) => s.storage), [fleet.storageConfig, node])
  // UI-02b: a snapshot reachable via several storages of one location is read through one of them. An encrypted one
  // needs a storage with the encryption key configured (the API says which: `decrypts`); the default is the first.
  const vias = backup.storages?.length > 1 ? backup.storages : null
  const decrypts = backup.encrypted ? backup.decrypts ?? [] : null
  const [via, setVia] = useState(backup.restore_via ?? backup.storage)
  const archive = backup.volids?.[via] ?? backup.volid
  const [mode, setMode] = useState('new')
  const [vmid, setVmid] = useState(String(freeVmid(fleet.guests)))
  const [storage, setStorage] = useState('')
  const [unique, setUnique] = useState(true)
  const [start, setStart] = useState(false)
  const overwrite = mode === 'overwrite'
  const idNum = Number(vmid)
  const taken = !overwrite && fleet.guests.some((g) => g.vmid === idNum)
  const idOk = Number.isInteger(idNum) && idNum >= 100 && idNum <= 999999999 && !taken
  const overReason = !vm ? 'the VM this backup came from is not in the cluster' : vm.status !== 'stopped' ? `${vm.name} is ${vm.status}: shut it down first` : null
  const run = async () => {
    const body = { archive, vmid: overwrite ? vm.vmid : idNum, unique: overwrite ? false : unique, start,
      ...(storage ? { storage } : {}), ...(overwrite ? { overwrite: true, confirm: vm.name } : {}) }
    const r = await ops.restore(node, body)
    const label = overwrite ? `Restore ${vm.name} from ${formatTimestamp(backup.ctime)}` : `Restore to new VM ${idNum}`
    trackTask(r, { label, target: `VM ${body.vmid} on ${node}`, by: me?.user ?? null, vmid: body.vmid })
    toast({ tone: 'info', title: `Started: ${label}`, body: 'Follow it in Tasks.' })
  }
  return (
    <ConfirmForm danger={overwrite} confirmLabel={overwrite ? `Restore over ${vm?.name}` : 'Restore to new VM'} cancelLabel={cancelLabel}
      confirmName={overwrite ? vm?.name ?? '' : null} testid="restore-dialog"
      summary={overwrite
        ? <p>Replaces {vm?.name} (VM {vm?.vmid}): its disks and configuration become those of the backup of {formatTimestamp(backup.ctime)}. What is on its disks now is lost.</p>
        : <p>Creates a new VM from the backup of {formatTimestamp(backup.ctime)} ({archive}). The original stays as it is.</p>}
      onConfirm={async () => { if (!overwrite && !idOk) throw new Error(taken ? `VM ${idNum} exists: pick a free ID` : 'A VMID is 100 to 999999999'); await run() }} onClose={onClose}>
      {vias && (
        <label className="block space-y-1">
          <span>Read the backup through</span>
          <select value={via} onChange={(e) => setVia(e.target.value)} data-testid="restore-via" className={`block w-full ${input}`}>
            {vias.map((s) => <option key={s} value={s} disabled={!!decrypts && !decrypts.includes(s)}>{s}{decrypts && !decrypts.includes(s) ? ' (no encryption key)' : ''}</option>)}
          </select>
          <span className={`block text-xs ${muted}`} data-testid="restore-via-note">
            {decrypts
              ? decrypts.length ? `Encrypted: read through a storage with the encryption key configured (${decrypts.join(', ')}); ${via} is the default.` : 'Encrypted, and none of these storages has the encryption key configured: the restore cannot read it.'
              : `Not encrypted: any of ${vias.join(', ')} can read it (same backup location).`}
          </span>
        </label>
      )}
      <fieldset className="space-y-1">
        <legend className="font-medium">Restore to</legend>
        <label className="flex gap-2"><input type="radio" checked={!overwrite} onChange={() => setMode('new')} data-testid="restore-mode-new" />A new VM (recommended)</label>
        <label className={`flex gap-2 ${overReason ? 'opacity-60' : ''}`}>
          <input type="radio" checked={overwrite} disabled={!!overReason} onChange={() => setMode('overwrite')} data-testid="restore-mode-overwrite" />
          Over {vm ? `${vm.name} (VM ${vm.vmid})` : 'the original VM'}{overReason ? ` (unavailable: ${overReason})` : ''}
        </label>
      </fieldset>
      {!overwrite && (
        <label className="block space-y-1"><span>New VMID</span>
          <input value={vmid} onChange={(e) => setVmid(e.target.value.replace(/\D/g, ''))} inputMode="numeric" data-testid="restore-vmid" className={`w-40 font-mono ${input}`} aria-invalid={!idOk} />
          {taken && <span className="block text-xs text-rose-700 dark:text-rose-300">VM {idNum} exists.</span>}
        </label>
      )}
      <label className="block space-y-1"><span>Disks to</span>
        <select value={storage} onChange={(e) => setStorage(e.target.value)} className={`w-full ${input}`} data-testid="restore-storage">
          <option value="">The storages in the backup</option>
          {storages.map((s) => <option key={s} value={s}>{s}</option>)}
        </select></label>
      {!overwrite && <label className="flex gap-2"><input type="checkbox" checked={unique} onChange={(e) => setUnique(e.target.checked)} />New MAC addresses (so it can run next to the original)</label>}
      <label className="flex gap-2"><input type="checkbox" checked={start} onChange={(e) => setStart(e.target.checked)} data-testid="restore-start" />Start it after the restore</label>
    </ConfirmForm>
  )
}
