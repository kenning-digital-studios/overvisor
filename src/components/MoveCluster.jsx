// SPDX-License-Identifier: AGPL-3.0-or-later
// The Migrate dialog's tab "Another cluster". The API names the clusters and nodes that can take the VM and checks every choice (the
// plan); the page shows what it answered and adds nothing of its own. It never has a host name, a fingerprint or a token.
import { CheckCircle2, HardDrive, Network } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { ops } from '../data'
import { currentCluster } from '../lib/cluster'
import { confirmMatches } from '../lib/confirm'
import { formatBytes } from '../lib/format'
import { outcomeUnknown } from '../lib/fwforms'
import { invalidate } from '../lib/invalidate'
import { emptyForm, goesTo, mapRows, moveBody, onlyNode, openChecks, planBody, planProblem, vmidProblem } from '../lib/moves'
import { needsSignin, useAfterSignin } from '../lib/pveSignin'
import { trackJob } from '../lib/taskStore'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { btnDanger } from './ConfirmDialog'
import { SlotFooter } from './FooterSlot'
import { Spinner, SubmitButton, focusProblem, useWriteGate } from './Gated'
import Menu from './Menu'
import { Chip } from './NodeGuests'
import { SigninHere } from './PveSignin'
import { btnNeutral, btnPrimary, focusRing, input, muted } from './ui'

const PLAN_WAIT_MS = 350  // a VM ID is typed digit by digit
const STATE = { blocked: ['red', 'Blocked'], unknown: ['neutral', 'Not known'], warn: ['amber', 'Warning'] }

/** The plan of the form on screen: `plan` is the last answer (for the tables), `current` says that it answers this very form. */
function usePlan(vm, form, on) {
  const body = on ? planBody(form) : null
  const key = body && JSON.stringify(body)
  const [got, setGot] = useState({ key: null, plan: null, error: null })
  const [round, setRound] = useState(0)
  useEffect(() => {
    if (!key) return undefined
    let live = true
    const t = setTimeout(() => {
      ops.movePlan(vm.node, vm.vmid, JSON.parse(key)).then(
        (plan) => live && setGot({ key, plan, error: null }),
        (error) => live && setGot((g) => ({ ...g, key, error })),
      )
    }, PLAN_WAIT_MS)
    return () => { live = false; clearTimeout(t) }
  }, [key, round, vm.node, vm.vmid])
  const same = got.plan?.target.cluster === form.cluster && got.plan?.target.node === form.node
  const current = !!key && got.key === key
  const again = () => { setGot((g) => ({ ...g, key: null, error: null })); setRound((n) => n + 1) }
  useAfterSignin(current ? got.error : null, again)
  return {
    plan: same ? got.plan : null, current: current && !got.error, checking: !!key && !current, error: current ? got.error : null,
    again,
  }
}

/** Disks or network cards: one menu for each source, in its first row; the other rows of that source follow it. */
function MapTable({ title, icon: Icon, rows, name, extra, options, value, onChange, testid }) {
  const id = useId()
  const th = 'px-2 py-1.5 font-medium first:pl-3'
  const cell = 'whitespace-nowrap px-2 py-1.5 font-mono text-[13px] first:pl-3'
  return (
    <section aria-labelledby={id} className="space-y-1.5">
      <h3 id={id} className="flex items-center gap-2 text-sm font-semibold"><Icon aria-hidden="true" className="h-4 w-4" />{title}</h3>
      <div className="overflow-hidden rounded-xl ring-1 ring-slate-200 dark:ring-white/[0.08]">
        <table className="w-full text-left text-sm" data-testid={testid}>
          <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}>
            <tr><th scope="col" className={th}>{name}</th><th scope="col" className={th}>{extra.label}</th><th scope="col" className={`hidden sm:table-cell ${th}`}>From</th><th scope="col" className={`w-3/5 sm:w-1/2 ${th}`}>To</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
            {rows.map((r) => {
              const to = r.from == null ? null : value(r.from)
              return (
                <tr key={r.key} data-row={r.key}>
                  {/* on a phone the source is below the name, so that the menu has room for the free space */}
                  <td className={cell}>{r.key}<span className={`block sm:hidden ${muted}`}>{r.from ?? '—'}</span></td>
                  <td className={cell}>{extra.of(r) ?? '—'}</td>
                  <td className={`hidden sm:table-cell ${cell}`}>{r.from ?? '—'}</td>
                  <td className="px-2 py-1.5">
                    {r.from == null ? '—' : r.first ? (
                      <select value={to} onChange={(e) => onChange(r.from, e.target.value)} aria-invalid={!to} aria-label={`${title}: ${r.from} to`} className={`w-full min-w-0 !px-2 !py-1 ${input}`}>
                        {!to && <option value="">Choose…</option>}
                        {options.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
                      </select>
                    ) : <span className={`px-2 font-mono text-[13px] ${muted}`}>{to || '—'}</span>}
                  </td>
                </tr>
              )
            })}
            {rows.length === 0 && <tr><td colSpan={4} className={`px-3 py-1.5 ${muted}`}>None</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  )
}

/** The checks that are not passed: a chip, what the API says, and what helps. */
function Checks({ checks, checking, error, onAgain }) {
  const open = openChecks(checks)
  return (
    <div data-testid="move-checks" data-state={checking ? 'checking' : error ? 'error' : open.length ? 'open' : 'passed'} className="space-y-2 text-sm">
      <div aria-live="polite">
        {checking && <p className="flex items-center gap-2"><Spinner />Checking…</p>}
        {error && <p className={needsSignin(error) ? '' : 'text-rose-800 dark:text-rose-300'}>{String(error.message ?? error)}</p>}
        {!checking && !error && open.length === 0 && <p className="flex items-center gap-2"><CheckCircle2 aria-hidden="true" className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />All checks passed</p>}
        {!checking && !error && open.length > 0 && (
          <ul className="divide-y divide-slate-100 rounded-xl ring-1 ring-slate-200 dark:divide-white/[0.06] dark:ring-white/[0.08]">
            {open.map((c, i) => (
              <li key={`${c.id}-${i}`} data-check={c.id} data-state={c.state} className="flex flex-wrap items-start gap-x-3 gap-y-1 px-3 py-2 sm:flex-nowrap">
                <span className="w-20 shrink-0"><Chip tone={STATE[c.state][0]}>{STATE[c.state][1]}</Chip></span>
                <span className="min-w-0 break-words">{c.text}{c.fix && <span className={`block ${muted}`}>{c.fix}</span>}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      {!checking && needsSignin(error) ? <SigninHere cid={currentCluster()} error={error} /> : !checking && (error || open.length > 0) && <button type="button" className={btnNeutral} onClick={onAgain} data-testid="move-again">Check again</button>}
    </div>
  )
}

export default function MoveCluster({ vm, onClose }) {
  const gate = useWriteGate()
  const targets = useAsync(() => (gate.allowed ? ops.moveTargets(vm.node, vm.vmid) : Promise.resolve(null)), [vm.node, vm.vmid, gate.allowed])
  const [form, setForm] = useState(emptyForm)
  const { plan, current, checking, error, again } = usePlan(vm, form, gate.allowed)
  const clusters = targets.data ?? null
  const cluster = clusters?.find((c) => c.id === form.cluster)
  const vmidWrong = vmidProblem(form.vmid)
  const [after, setAfter] = useState('keep')
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [refused, setRefused] = useState(null)
  const [unsure, setUnsure] = useState(null)  // sent, and no answer says whether it began: never sent again from here
  /** Another target: what was said about the original was said for the one before. */
  const aim = (next) => { setForm(next); setAfter('keep'); setTyped('') }
  useEffect(() => { setRefused(null) }, [form])
  const pick = (map) => (from, to) => setForm((f) => ({ ...f, [map]: { ...f[map], [from]: to } }))

  const why = unsure ? 'Look at the tasks first.' : busy ? null : !gate.allowed ? gate.reason : !form.cluster ? 'Choose a cluster first.' : !form.node ? 'Choose a node first.' : vmidWrong ? 'Fix the VM ID first.'
    : checking ? 'Checking…' : error || !current || !plan ? 'The checks could not run.' : planProblem(plan)
      ?? (after === 'delete' && !confirmMatches(typed, plan.source.name) ? `Type ${plan.source.name} above to confirm.` : null)
  const showWhy = () => {
    const box = document.querySelector('[data-testid=move-cluster]')
    focusProblem(!form.cluster ? box?.querySelector('[data-testid=move-to-cluster]') : !form.node ? box?.querySelector('[data-testid=move-to-node]')
      : box?.querySelector('[aria-invalid=true]') ?? (after === 'delete' && plan && !planProblem(plan) ? box?.querySelector('[data-testid=move-confirm]') : null) ?? box?.querySelector('[data-testid=move-checks]'))
  }
  const submit = async () => {
    setBusy(true)
    setRefused(null)
    try {
      const started = await ops.move(vm.node, vm.vmid, moveBody(plan, after, typed))
      if (!started?.job) { setUnsure(new Error('The answer names no job.')); return }
      const title = `Move ${plan.source.name} to ${cluster.name}`
      trackJob(started.job, { kind: 'move-cluster', title, chains: [{ vmid: vm.vmid, name: plan.source.name, node: vm.node, status: 'running', steps: [] }] })
      toast({ tone: 'info', title: `Started: ${title}`, body: 'Follow it in Tasks.' })
      onClose()
    } catch (e) {
      if (outcomeUnknown(e)) setUnsure(e)
      else { setRefused(e); again() }  // the plan it was refused for is an old one now
    } finally {
      setBusy(false)
      invalidate({ vmid: vm.vmid, node: vm.node })
    }
  }

  return (
    <div className="space-y-4" data-testid="move-cluster">
      {!gate.allowed && <p id="move-gate" data-testid="move-gate" className={`text-sm ${muted}`}>{gate.reason}</p>}
      {gate.allowed && targets.error && <p role="alert" data-testid="move-error" className="text-sm text-rose-800 dark:text-rose-300">{String(targets.error.message ?? targets.error)}</p>}
      {gate.allowed && !targets.error && !clusters && <p role="status" className={`text-sm ${muted}`}>Loading…</p>}
      {clusters?.length === 0 && <p className={`text-sm ${muted}`} data-testid="move-none">No other cluster</p>}
      {clusters?.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <Menu label={`Cluster: ${cluster?.name ?? 'choose…'}`} menuLabel="Cluster" testid="move-to-cluster" entries={clusters.map((c) => ({
            id: c.id, label: c.name, hint: c.site || undefined, testid: `to-cluster-${c.id}`, reason: c.ready ? null : c.reason ?? 'Not ready',
            onSelect: () => { if (c.id !== form.cluster) aim(emptyForm(c.id, onlyNode(c))) },
          }))} />
          {cluster && (
            <Menu label={`Node: ${form.node || 'choose…'}`} menuLabel="Node" testid="move-to-node" entries={cluster.nodes.map((n) => ({
              id: n.node, label: n.node, testid: `to-node-${n.node}`, reason: n.ready ? null : n.reason ?? 'Not ready',
              onSelect: () => { if (n.node !== form.node) aim((f) => ({ ...emptyForm(f.cluster, n.node), vmid: f.vmid })) },
            }))} />
          )}
          {cluster && form.node && (
            <label className="flex items-center gap-2 text-sm">
              <span className={muted}>VM ID</span>
              <input value={form.vmid} placeholder={plan ? String(plan.target.vmid) : ''} onChange={(e) => setForm((f) => ({ ...f, vmid: e.target.value.trim() }))} inputMode="numeric" maxLength={9}
                aria-invalid={!!vmidWrong} aria-describedby={vmidWrong ? 'move-vmid-wrong' : undefined} data-testid="move-vmid" className={`w-28 font-mono ${input}`} />
              {vmidWrong && <span id="move-vmid-wrong" className="text-xs text-rose-800 dark:text-rose-300">{vmidWrong}</span>}
            </label>
          )}
          {plan && <span className="text-sm" data-testid="move-mode"><span className={muted}>Mode</span> {plan.online ? 'Live' : 'Stopped'}</span>}
        </div>
      )}
      {plan && (
        <>
          <MapTable title="Disks" icon={HardDrive} testid="move-disks" rows={mapRows(plan.source.disks, 'storage')}
            name="Disk" extra={{ label: 'Size', of: (r) => (r.size == null ? null : formatBytes(r.size)) }}
            options={plan.target.storages.map((s) => ({ id: s.storage, label: `${s.storage} (${formatBytes(s.avail)} free)` }))}
            value={(from) => goesTo(form.storages, plan.storages, from)} onChange={pick('storages')} />
          <MapTable title="Network" icon={Network} testid="move-nics" rows={mapRows(plan.source.nics, 'bridge')}
            name="Card" extra={{ label: 'VLAN', of: (r) => r.tag }}
            options={plan.target.bridges.map((b) => ({ id: b.bridge, label: b.kind === 'vnet' ? `${b.bridge} (VNet)` : b.bridge }))}
            value={(from) => goesTo(form.bridges, plan.bridges, from)} onChange={pick('bridges')} />
        </>
      )}
      {(checking || error || (current && plan)) && <Checks checks={plan?.checks} checking={checking} error={error} onAgain={again} />}
      {plan && (
        <fieldset className="space-y-1.5 text-sm" data-testid="move-after">
          <legend className="mb-1.5 text-sm font-semibold">Original afterwards</legend>
          {[['keep', 'Keep, stopped and locked'], ['delete', 'Delete']].map(([id, label]) => (
            <label key={id} className="flex w-fit items-center gap-2">
              <input type="radio" name="move-after" value={id} checked={after === id} onChange={() => { setAfter(id); setTyped('') }} className={`h-4 w-4 accent-cobalt ${focusRing}`} />{label}
            </label>
          ))}
          {after === 'delete' && (
            <label className="block space-y-1 pt-1">
              <span>Type <span className="rounded bg-slate-100 px-1 font-mono font-semibold dark:bg-raised">{plan.source.name}</span> to confirm</span>
              <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} aria-label={`Type ${plan.source.name} to confirm`} data-testid="move-confirm" className={`block w-full font-mono ${input}`} />
            </label>
          )}
        </fieldset>
      )}
      {refused && <p role="alert" data-testid="move-refused" className="text-sm text-rose-800 dark:text-rose-300">{String(refused.message ?? refused)}</p>}
      {unsure && <p role="alert" data-testid="move-unsure" className="text-sm text-rose-800 dark:text-rose-300">{String(unsure.message ?? unsure).replace(/\.$/, '')}. It is not known whether the move started: look at the tasks of {vm.node}.</p>}
      <SlotFooter>
        <button type="button" className={btnNeutral} onClick={onClose}>Cancel</button>
        <SubmitButton type="button" className={after === 'delete' ? btnDanger : btnPrimary} reason={why} reasonAt={!gate.allowed ? 'move-gate' : null} onBlocked={showWhy} busy={checking || busy} disabled={busy} onClick={submit} testid="move-submit">
          {busy ? 'Starting…' : cluster ? `Move to ${cluster.name}` : 'Move'}
        </SubmitButton>
      </SlotFooter>
    </div>
  )
}
