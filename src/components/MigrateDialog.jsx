// SPDX-License-Identifier: AGPL-3.0-or-later
import { AlertTriangle, Ban, CheckCircle2, Cloud, HardDrive, Loader2, Network, Server } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { IS_LIVE, getRemotes, getStorage, ops } from '../data'
import { formatBytes, formatPct } from '../lib/format'
import { formatClock, formatTimestamp, zoneAbbr } from '../lib/time'
import { placementViolations } from '../lib/placement'
import { alongOf } from '../lib/ctActions'
import { bindingReason, parseDisks } from '../lib/vm'
import { HaRestartNote, useHaRestart } from './ct/HaRestart'
import Dialog from './Dialog'
import { SubmitButton, focusProblem, useWriteGate } from './Gated'
import { useRunTask } from './VmActions'
import { STATE_LABEL } from '../lib/health'
import HealthBar, { STATE_TEXT } from './HealthBar'
import { btnNeutral, btnPrimary, focusRing, muted } from './ui'

/** A node's CPU or memory bar with its number, coloured by the health standard. */
function NodeBar({ health, label }) {
  if (!health) return <span className={muted}>—</span>
  return (
    <span className="flex min-w-0 items-center gap-2">
      <HealthBar health={health} label={label} className="h-2 min-w-[2rem] flex-1" />
      <span className={`w-14 shrink-0 text-right font-mono tabular-nums ${STATE_TEXT[health.state]}`}>{formatPct(health.value)}</span>
    </span>
  )
}

const nics = (config) => Object.keys(config ?? {}).filter((k) => /^net\d+$/.test(k)).sort().map((k) => ({ key: k, bridge: /bridge=([^,]+)/.exec(config[k])?.[1] ?? '?' }))

export function Section({ title, icon: Icon, children, id }) {
  return (
    <section aria-labelledby={id} className="space-y-2">
      <h3 id={id} className="flex items-center gap-2 text-sm font-semibold"><Icon aria-hidden="true" className="h-4 w-4" />{title}</h3>
      {children}
    </section>
  )
}

/** The choice of the target node, for a VM and for a container (ct/CtMigrateDialog.jsx): load, memory, and the HA rules a move would break. */
export function TargetNodes({ vm, fleet, target, onTarget, violationsFor }) {
  const candidates = fleet.nodes.filter((n) => n.node !== vm.node)
  const nodeH = (n) => fleet.health?.byNode.get(n.node)
  const guestsOn = (node) => fleet.guests.filter((g) => g.node === node && g.status === 'running').length
  const measuredAt = `${formatClock(fleet.liveAt)} ${zoneAbbr(fleet.liveAt)}`
  return (
    <div role="radiogroup" aria-labelledby="mig-target" className="grid gap-2 sm:grid-cols-2">
      {candidates.map((n) => {
        const v = violationsFor(n.node)
        const off = n.status !== 'online'
        const checked = target === n.node
        return (
          <label key={n.node} data-testid={`target-${n.node}`}
            className={`relative block cursor-pointer rounded-xl p-3 ring-1 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-cobalt dark:has-[:focus-visible]:ring-cobalt-soft ${checked ? 'bg-cobalt-tint ring-cobalt dark:bg-cobalt-soft/10 dark:ring-cobalt-soft' : 'ring-slate-300 hover:bg-slate-50 dark:ring-white/10 dark:hover:bg-white/10'} ${off ? 'cursor-not-allowed opacity-60' : ''}`}>
            <input type="radio" name="target" value={n.node} checked={checked} disabled={off} onChange={() => onTarget(n.node)} className="sr-only" />
            <span className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold">{n.node}</span>
              <span className={`text-xs ${muted}`}>{off ? 'offline' : `${guestsOn(n.node)} running guests`}</span>
            </span>
            <span className="mt-2 grid grid-cols-[3rem_1fr] items-center gap-x-2 gap-y-1 text-xs">
              <span className={muted}>CPU</span><NodeBar health={nodeH(n)?.cpu} label={`${n.node} CPU`} />
              <span className={muted}>RAM</span><NodeBar health={nodeH(n)?.mem} label={`${n.node} memory`} />
            </span>
            <span className={`mt-1 block text-xs ${muted}`}>{nodeH(n)?.cores ?? n.maxcpu} CPUs · {formatBytes(nodeH(n)?.memInUse ?? n.mem)} of {formatBytes(nodeH(n)?.memTotal ?? n.maxmem)} in use{nodeH(n)?.live && !IS_LIVE ? ` (${measuredAt})` : ''}</span>
            {v.length > 0 && (
              <span className="mt-2 block text-xs font-medium text-amber-800 dark:text-amber-300">
                <AlertTriangle aria-hidden="true" className="mr-1 inline h-3.5 w-3.5" />Breaks {v.map((x) => x.rule).join(', ')}
              </span>
            )}
          </label>
        )
      })}
    </div>
  )
}

/**
 * The HA rules that a move would break, for both Migrate dialogs. `forNode`: for a node's card. `violations`: for the target, once the API's
 * check has said who moves along (`along`, sids; `pending` while it runs): a keep-together partner that HA moves too stays together, and only one
 * that stays behind breaks the rule. The cards leave those rules out for a guest that HA manages, since the check knows one target only.
 * `ack` is a yes to the rules that were on screen: other rules, or another target, ask again.
 */
export function useBrokenRules({ vm, fleet, target, along, pending }) {
  const [yes, setYes] = useState(/** @type {string|null} */ (null))
  const broken = (node, more) => placementViolations({ vmid: vm.vmid, kind: vm.kind === 'ct' ? 'ct' : 'vm', target: node, rules: fleet.haRules, resources: fleet.resources, ...more })
  const violations = target && !pending ? broken(target, { along: (along ?? []).map((g) => g.sid) }) : []
  const names = violations.map((v) => v.rule).join(',')
  useEffect(() => { setYes(null) }, [target])
  return { forNode: (node) => broken(node, { together: !vm.haManaged }), violations, ack: yes !== null && yes === names, setAck: (on) => setYes(on ? names : null) }
}

/**
 * Migrate within the cluster (ACT-01): choosing a target asks overvisor-api for Proxmox's own precondition check
 * (GET …/migrate?target=); the button is enabled only once that answer is in and has no blockers. The move is a
 * Proxmox task in the tray.
 * @param {{ vm: {vmid:number,name:string,node:string,status:string,kind:'vm'|'ct',haManaged:boolean}, config: Record<string,any>|null, fleet: any, onClose: () => void }} props
 */
export default function MigrateDialog({ vm, config, fleet, onClose, initialTarget = '' }) {
  const [mode, setMode] = useState('cluster')
  // CLU-01: a link with ?do=migrate&target= opens this dialog with its target chosen; the same checks and confirmation follow.
  const [target, setTarget] = useState(initialTarget && fleet.nodes.some((n) => n.node === initialTarget && n.node !== vm.node) ? initialTarget : '')
  const [online, setOnline] = useState(vm.status === 'running')
  // Proxmox's targetstorage is a storage map (source storage → target storage), so local disks are mapped per
  // source storage: every disk on the same storage goes to the same place.
  const [targetStorage, setTargetStorage] = useState({})
  const [checkOf, setCheck] = useState(null)
  const check = checkOf?.target === target ? checkOf : null  // never the previous target's, not for one frame
  const [round, setRound] = useState(0)  // the check again, after the API asked for the restart of a container
  const [targetPools, setTargetPools] = useState(null)
  const [remotes, setRemotes] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const gate = useWriteGate()
  const run = useRunTask()

  const bound = config ? bindingReason(config, vm.node) : null
  const disks = useMemo(() => (config ? parseDisks(config, fleet.storageConfig) : null), [config, fleet.storageConfig])
  const localDisks = (disks ?? []).filter((d) => !d.shared && !d.isIso)
  const localIso = (disks ?? []).filter((d) => d.isIso && !d.shared)
  const { forNode, violations, ack, setAck } = useBrokenRules({ vm, fleet, target, along: check?.pre?.along, pending: gate.allowed && (!check || check.state === 'checking') })

  useEffect(() => { getRemotes().then(setRemotes, () => setRemotes([])) }, [])
  useEffect(() => {
    setError(null)
    setTargetPools(null)
    if (!target) return undefined
    let live = true
    getStorage(target).then((pools) => {
      if (!live) return
      const usable = pools.filter((p) => Number(p.active) === 1 && Number(p.enabled) !== 0 && String(p.content).split(',').includes('images'))
      setTargetPools(usable)
      setTargetStorage(Object.fromEntries(localDisks.map((d) => [d.storage, usable.find((p) => p.storage === d.storage)?.storage ?? usable.find((p) => !Number(p.shared))?.storage ?? usable[0]?.storage ?? ''])))
    }, () => live && setTargetPools([]))
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target])
  useEffect(() => {
    setCheck(null)
    if (!target || !gate.allowed) return undefined
    let live = true
    setCheck({ target, state: 'checking' })
    ops.migrateCheck(vm.node, vm.vmid, target).then(
      (pre) => live && setCheck({ target, state: 'done', blockers: pre?.blockers ?? [], pre }),
      (e) => live && setCheck({ target, state: 'error', error: e }),
    )
    return () => { live = false }
  }, [target, round, gate.allowed, vm.node, vm.vmid])

  const sources = [...new Set(localDisks.map((d) => d.storage))]
  const missingStorage = sources.some((st) => !targetStorage[st])
  const blocked = bound ? bound : localIso.length ? `Local ISO mounted (${localIso.map((d) => `${d.key} ${d.storage}:${d.volume}`).join(', ')}): eject it first` : null
  const checked = check?.state === 'done' && check.blockers.length === 0
  // LXC-01: a running container that HA moves along with this VM restarts; the API's check names who goes along
  const along = alongOf(check?.pre?.along)
  const restart = useHaRestart(along.restarting.length > 0, target)
  const canSubmit = gate.allowed && mode === 'cluster' && !blocked && target && !missingStorage && (violations.length === 0 || ack) && !busy && targetPools && checked
  // UI-03: why Migrate cannot run yet, shown at the button (never only a dimmed button); a click goes to what to do.
  const why = busy ? null : !gate.allowed ? gate.reason : mode !== 'cluster' ? 'Migrating to another cluster is not built yet.'
    : blocked ? 'This VM cannot be migrated (see above).' : !target ? 'Choose a target node first.'
      : check?.state === 'checking' ? `Waiting for Proxmox's check of ${target}…` : check?.state === 'error' ? "Proxmox's check could not run (see above)."
        : check?.state === 'done' && check.blockers.length ? "Proxmox's check found blockers (see above)." : !targetPools ? 'Reading the storages of the target…'
          : missingStorage ? 'Choose a target storage for every local disk.' : violations.length && !ack ? 'Confirm the HA rule warning first.' : !checked ? `Waiting for Proxmox's check of ${target}…` : null
  const showWhy = () => {
    const dlg = document.querySelector('dialog[open]') ?? document
    const el = !gate.allowed ? null : !target ? dlg.querySelector('input[name=target]:not([disabled])')
      : missingStorage ? [...dlg.querySelectorAll('select')].find((x) => !x.value && !x.disabled)
        : violations.length && !ack ? dlg.querySelector('[data-testid=ack-violation]') : null
    focusProblem(el || dlg.querySelector('[data-testid=migrate-submit-reason], [data-testid=migrate-gate]'))
  }

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const map = Object.fromEntries(sources.filter((st) => targetStorage[st] && targetStorage[st] !== st).map((st) => [st, targetStorage[st]]))
      const body = { target, online: vm.status === 'running' ? online : false, with_local_disks: localDisks.length > 0 || undefined, targetstorage: Object.keys(map).length ? map : undefined, ...restart.body }
      await run(restart.guard(() => ops.migrate(vm.node, vm.vmid, body)), { label: `Migrate ${vm.name} to ${target}`, target: `${vm.name} from ${vm.node}`, vmid: vm.vmid })
      onClose()
    } catch (e) {
      setError(e)
      setBusy(false)
      if (e?.code === 'restart_required') setRound((n) => n + 1)
    }
  }

  const tabCls = (on) => `inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium ${focusRing} ${on ? 'bg-cobalt text-white' : 'text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-white/10'}`

  return (
    <Dialog open wide onClose={onClose} title={`Migrate ${vm.name} (VM ${vm.vmid}) from ${vm.node}`} labelledBy="migrate-title"
      footer={(
        <>
          {!gate.allowed && <span id="migrate-gate" className={`mr-auto text-xs ${muted}`} data-testid="migrate-gate">{gate.reason}</span>}
          <button type="button" className={btnNeutral} onClick={onClose}>Cancel</button>
          <SubmitButton type="button" className={btnPrimary + ' disabled:cursor-not-allowed disabled:opacity-50'} reason={canSubmit ? null : why} reasonAt={!gate.allowed ? 'migrate-gate' : null}
            onBlocked={showWhy} disabled={busy} busy={busy || check?.state === 'checking'} onClick={submit} testid="migrate-submit">
            {busy ? 'Starting…' : !target ? 'Choose a target' : check?.state === 'checking' ? 'Checking…' : `Migrate to ${target}`}
          </SubmitButton>
        </>
      )}>
      {blocked ? (
        <div role="alert" data-testid="migrate-blocked" className="flex gap-3 rounded-xl bg-rose-50 p-4 text-rose-950 ring-1 ring-rose-300 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30">
          <Ban aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0" />
          <div><p className="font-semibold">This VM cannot be migrated.</p><p className="text-sm">{blocked}</p></div>
        </div>
      ) : (
        <div className="space-y-5">
          <div role="tablist" aria-label="Destination" className="flex flex-wrap gap-1">
            <button type="button" role="tab" aria-selected={mode === 'cluster'} className={tabCls(mode === 'cluster')} onClick={() => setMode('cluster')}><Server aria-hidden="true" className="h-4 w-4" />This cluster ({fleet.cluster})</button>
            <button type="button" role="tab" aria-selected={mode === 'remote'} className={tabCls(mode === 'remote')} onClick={() => setMode('remote')}><Cloud aria-hidden="true" className="h-4 w-4" />Another cluster (remote)</button>
          </div>

          {mode === 'remote' ? (
            <div data-testid="remote-empty" className={`space-y-2 rounded-xl border border-dashed border-slate-300 p-5 text-sm dark:border-slate-700`}>
              {/* CLU-01: Overvisor now has several clusters; moving a VM between them is out of scope for now. */}
              <p className="font-semibold" data-testid="remote-not-yet">Migrate to another cluster: not yet. Overvisor shows several clusters, but moving a VM between them (remote migrate) is not built.</p>
              {remotes === null ? <p className={muted}>Loading remotes…</p> : remotes.length === 0 ? (
                <>
                  <p className="font-semibold">No remote clusters yet</p>
                  <p>Remotes registered in Proxmox Datacenter Manager appear here as migration targets. {IS_LIVE ? 'PDM is not connected yet, so there are none.' : 'This example data has one cluster and no PDM remotes.'}</p>
                  <p className={muted}>A remote migration also asks for a target storage for every disk and a network-bridge mapping for every NIC ({nics(config).map((n) => `${n.key} on ${n.bridge}`).join(', ') || (IS_LIVE ? 'none' : 'none in the example data')}).</p>
                </>
              ) : (
                <p>Remote migration is not built yet in this prototype ({remotes.length} remote{remotes.length === 1 ? '' : 's'} found).</p>
              )}
            </div>
          ) : (
            <>
              <Section title="Target node" icon={Server} id="mig-target">
                <TargetNodes vm={vm} fleet={fleet} target={target} onTarget={setTarget} violationsFor={forNode} />
                {vm.haManaged && <p className={`text-xs ${muted}`}>HA-managed: the move is carried out by the HA manager, which enforces the cluster's HA rules.</p>}
              </Section>

              {violations.length > 0 && (
                <div role="alert" data-testid="placement-warning" className="space-y-2 rounded-xl bg-amber-50 p-4 text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
                  <p className="flex items-center gap-2 font-semibold"><AlertTriangle aria-hidden="true" className="h-5 w-5" />Moving to {target} breaks {violations.length === 1 ? 'an HA rule' : `${violations.length} HA rules`}</p>
                  <ul className="list-disc space-y-1 pl-6 text-sm">
                    {violations.map((x) => <li key={x.rule}><span className="font-semibold">{x.rule}</span>: {x.message}{x.comment ? <span className="block opacity-90">Rule note: {x.comment}</span> : null}</li>)}
                  </ul>
                  <label className="flex items-center gap-2 text-sm font-medium">
                    <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className={`h-4 w-4 accent-amber-700 ${focusRing}`} data-testid="ack-violation" />
                    I understand; migrate it anyway
                  </label>
                </div>
              )}

              <Section title="What moves" icon={HardDrive} id="mig-disks">
                {disks === null ? (
                  <p className={`text-sm ${muted}`}>{IS_LIVE ? 'The disk layout of this guest is unknown' : 'The disk layout of this guest is not in the prototype data'}, so target storage cannot be chosen here.</p>
                ) : (
                  <ul className="divide-y divide-slate-200 rounded-xl ring-1 ring-slate-200 dark:divide-white/[0.08] dark:ring-white/[0.08]">
                    {disks.map((d) => (
                      <li key={d.key} data-testid={`disk-${d.key}`} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 text-sm">
                        <span className="w-20 font-mono">{d.key}</span>
                        <span className="min-w-0 flex-1 break-all">{d.storage}:{d.volume}{d.sizeLabel ? ` · ${d.sizeLabel}` : ''}{d.isCloudinit ? ' · cloud-init' : ''}</span>
                        {d.shared ? (
                          <span className="text-emerald-800 dark:text-emerald-300">Stays on {d.storage} (shared)</span>
                        ) : d.isIso ? (
                          <span className="text-rose-800 dark:text-rose-300">Local ISO: eject before migrating</span>
                        ) : (
                          <label className="flex items-center gap-2">
                            <span className={muted}>Local: copy to</span>
                            <select value={targetStorage[d.storage] ?? ''} disabled={!targetPools} onChange={(e) => setTargetStorage((s) => ({ ...s, [d.storage]: e.target.value }))}
                              aria-label={`Target storage for ${d.key} (and every disk on ${d.storage})`} className={`rounded-lg bg-white px-2 py-1 ring-1 ring-inset ring-slate-300 dark:bg-well dark:ring-white/15 ${focusRing}`}>
                              {!targetPools && <option value="">choose a target node first</option>}
                              {targetPools?.map((p) => (
                                <option key={p.storage} value={p.storage} disabled={d.size != null && p.avail < d.size}>
                                  {p.storage} ({formatBytes(p.avail)} free{d.size != null && p.avail < d.size ? ', too small' : ''})
                                </option>
                              ))}
                            </select>
                          </label>
                        )}
                      </li>
                    ))}
                    {disks.length === 0 && <li className={`px-3 py-2 text-sm ${muted}`}>No disks.</li>}
                  </ul>
                )}
                {localDisks.length > 0 && <p className={`text-xs ${muted}`}>Local disks are copied to the target over the migration network; shared disks are not copied. Proxmox maps storage to storage, so all disks on one storage go to the same target storage.</p>}
              </Section>

              <Section title="Mode" icon={Network} id="mig-mode">
                <div className="flex flex-wrap items-center gap-3 text-sm">
                  <button type="button" role="switch" aria-checked={online} aria-labelledby="online-label" disabled={vm.status !== 'running'} onClick={() => setOnline((o) => !o)} data-testid="online-toggle"
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${online ? 'bg-cobalt' : 'bg-slate-400 dark:bg-slate-600'} ${focusRing}`}>
                    <span className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${online ? 'translate-x-5' : 'translate-x-0.5'}`} />
                  </button>
                  <span id="online-label" className="font-medium">{online ? 'Online (live): the VM keeps running while it moves' : 'Offline: the VM is shut down for the move'}</span>
                  {vm.status !== 'running' && <span className={muted}>The VM is {vm.status}, so the move is offline.</span>}
                </div>
              </Section>
              {target && gate.allowed && (
                <div data-testid="migrate-check" data-state={check?.state ?? 'idle'} aria-live="polite"
                  className={`flex gap-3 rounded-xl p-3 text-sm ring-1 ${check?.state === 'done' && check.blockers.length === 0 ? 'bg-emerald-50 text-emerald-950 ring-emerald-300 dark:bg-emerald-500/10 dark:text-emerald-100 dark:ring-emerald-400/30' : check?.state === 'checking' ? 'bg-slate-50 ring-slate-200 dark:bg-white/5 dark:ring-white/10' : 'bg-rose-50 text-rose-950 ring-rose-300 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30'}`}>
                  {check?.state === 'checking' ? <Loader2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 animate-spin motion-reduce:animate-none" />
                    : check?.state === 'done' && check.blockers.length === 0 ? <CheckCircle2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0" />
                      : <Ban aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0" />}
                  <div className="min-w-0">
                    {check?.state === 'checking' && <p>Asking Proxmox whether {vm.name} can move to {target}…</p>}
                    {check?.state === 'done' && check.blockers.length === 0 && <p><span className="font-semibold">Proxmox's check passed.</span> {vm.name} can move to {target}.</p>}
                    {check?.state === 'done' && check.blockers.length > 0 && (
                      <>
                        <p className="font-semibold">Proxmox's check found {check.blockers.length === 1 ? 'a blocker' : `${check.blockers.length} blockers`}</p>
                        <ul className="list-disc pl-5" data-testid="migrate-blockers">{check.blockers.map((b) => <li key={b}>{b}</li>)}</ul>
                      </>
                    )}
                    {check?.state === 'error' && <p>The check could not run: {String(check.error.message ?? check.error)}</p>}
                  </div>
                </div>
              )}
              {checked && restart.shown && <HaRestartNote names={restart.named}>{along.count > 0 ? <span data-testid="moves-along">HA rules move these with it: {along.text}.</span> : null}</HaRestartNote>}
              {checked && !restart.shown && along.count > 0 && <p data-testid="moves-along" className="text-sm">HA rules move these with it: {along.text}.</p>}
              {restart.holds(error) && <p role="alert" data-testid="migrate-error" className="text-sm text-rose-700 dark:text-rose-300">{String(error.message ?? error)}</p>}
              {target && targetPools && (
                <p className={`text-xs ${muted}`}>Target {target}: {(() => { const h = fleet.health?.byNode.get(target); return h ? `CPU ${formatPct(h.cpu.value)} (15-min average), memory ${formatPct(h.mem.value)} in use, as of ${formatTimestamp(h.live ? fleet.liveAt : fleet.asOf)}; CPU ${STATE_LABEL[h.cpu.state]}, memory ${STATE_LABEL[h.mem.state]}.` : 'no figures.' })()}</p>
              )}
            </>
          )}
        </div>
      )}
    </Dialog>
  )
}
