// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: move a container to another node: from its page, its HA panel and the HA page. A running container cannot
// move live: it is shut down, moved and started, and the dialog says so, with the time allowed, before it sends restart: true.
// The API's check (GET /cts/…/migrate?target=) says what runs, what is copied and what stops the move; a move that is stopped
// has no button that tries anyway, since the attempt alone costs a restart.
import { AlertTriangle, Ban, HardDrive, Loader2, Server } from 'lucide-react'
import { useEffect, useState } from 'react'
import { ops } from '../../data'
import { alongOf, alongText, blockerFix, moveBlockers, moveText, restartsText, secondsOk } from '../../lib/ctActions'
import { currentCluster } from '../../lib/cluster'
import { needsSignin, useAfterSignin } from '../../lib/pveSignin'
import { invalidate } from '../../lib/invalidate'
import { toast } from '../../lib/toasts'
import Dialog from '../Dialog'
import { SubmitButton, focusProblem, useWriteGate } from '../Gated'
import { Section, TargetNodes, useBrokenRules } from '../MigrateDialog'
import { Chip } from '../NodeGuests'
import { SigninHere } from '../PveSignin'
import { useRunTask } from '../VmActions'
import { btnNeutral, btnPrimary, focusRing, input, muted } from '../ui'

const RED = 'bg-rose-50 text-rose-950 ring-rose-300 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30'
const PLAIN = 'bg-slate-100 ring-slate-200 dark:bg-white/5 dark:ring-white/10'

/** What the HA manager answered to a move (api/app/ha.py): where to, and the guests that it moves along; containers among them restart. */
export function haMoveToast(name, target, answer, guests) {
  const along = alongText(answer?.comigrated, guests)
  toast({ tone: 'ok', title: `HA is moving ${name} to ${answer?.requested_node ?? target}`, body: along.count ? `Moves along: ${along.text}.` : undefined })
}

/** @param {{ vm: { vmid: number, name: string, node: string, haManaged?: boolean }, fleet: any, initialTarget?: string, onClose: () => void }} props */
export default function CtMigrateDialog({ vm, fleet, initialTarget = '', onClose }) {
  const [target, setTarget] = useState(fleet.nodes.some((n) => n.node === initialTarget && n.node !== vm.node && n.status === 'online') ? initialTarget : '')
  const [checkOf, setCheck] = useState(/** @type {any} */ (null))
  const check = checkOf?.target === target ? checkOf : null // never the previous target's, not for one frame
  const [round, setRound] = useState(0) // the check again, after the API said that the container runs now
  const [seconds, setSeconds] = useState(/** @type {string|null} */ (null))
  // the containers a 409 restart_required named, for that target: they restart, also when the check does not say so
  const [asked, setAsked] = useState(/** @type {{ target: string, containers: Array<{ sid: string, name?: string }> }|null} */ (null))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(/** @type {any} */ (null))
  const gate = useWriteGate()
  const run = useRunTask()
  const { forNode, violations, ack, setAck } = useBrokenRules({ vm: { ...vm, kind: 'ct' }, fleet, target, along: check?.pre?.along, pending: gate.allowed && (!check || check.state === 'checking') })

  useEffect(() => { setError(null) }, [target])
  useEffect(() => {
    setCheck(null)
    if (!target || !gate.allowed) return undefined
    let current = true
    setCheck({ target, state: 'checking' })
    ops.ct.migrateCheck(vm.node, vm.vmid, target).then(
      (pre) => current && setCheck({ target, state: 'done', pre, blockers: moveBlockers(pre, target) }),
      (e) => current && setCheck({ target, state: 'error', error: e }))
    return () => { current = false }
  }, [target, round, gate.allowed, vm.node, vm.vmid])
  const unsigned = check?.state === 'error' && needsSignin(check.error)
  useAfterSignin(check?.error, () => setRound((n) => n + 1))

  const pre = check?.state === 'done' ? check.pre : null
  const self = { sid: `ct:${vm.vmid}`, name: vm.name }
  const named = asked?.target === target ? asked.containers : []
  const restarts = !!pre?.running || named.some((c) => c.sid === self.sid)
  const ha = pre ? !!pre.ha : !!vm.haManaged
  const allowed = seconds ?? String(pre?.timeout_default ?? 180)
  const blocked = !!check?.blockers?.length
  // who else HA moves with it is the API's to say (`along` of its check, and `containers` of its refusal); nothing is worked out here
  const along = alongOf(pre?.along)
  const others = [...along.restarting, ...named].filter((c) => c.sid !== self.sid)
  const badTime = restarts && !ha && !secondsOk(allowed)
  const why = busy ? null : !gate.allowed ? gate.reason : !target ? 'Choose a target node first.'
    : check?.state === 'error' ? 'The check could not run (see above).' : !pre ? `Waiting for the check of ${target}…`
      : blocked ? 'It cannot move there (see above).' : badTime ? 'Fix the time first.' : violations.length && !ack ? 'Confirm the HA rule warning first.' : null

  const showWhy = () => {
    const dlg = document.querySelector('dialog[open]') ?? document
    focusProblem(dlg.querySelector(!target ? 'input[name=target]:not([disabled])' : badTime ? '[data-testid=ct-migrate-timeout]' : violations.length && !ack && pre && !blocked ? '[data-testid=ack-violation]' : '[data-testid=migrate-submit-reason], [data-testid=migrate-gate]'))
  }
  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      const label = `Migrate ${vm.name} to ${target}`
      // `restart` is what the sentence on screen said; the API refuses when the container has started since
      const sent = ops.ct.migrate(vm.node, vm.vmid, { target, restart: restarts || others.length > 0, ...(restarts && !ha ? { timeout: Number(allowed) } : {}) })
      const answer = await sent
      if (answer?.upid) await run(Promise.resolve(answer), { label, target: `${vm.name} from ${vm.node}`, vmid: vm.vmid })
      else { // the HA manager took it: no task of ours; its own tasks come later, in the cluster's list
        haMoveToast(vm.name, target, answer, fleet.guests)
        invalidate({ vmid: vm.vmid, node: vm.node })
      }
      onClose()
    } catch (e) {
      setError(e)
      setBusy(false)
      if (e?.code === 'restart_required') setAsked({ target, containers: e.body?.containers?.length ? e.body.containers : [self] })
      if (e?.code === 'restart_required' || e?.code === 'migrate_blocked') setRound((n) => n + 1)
    }
  }

  return (
    <Dialog open wide onClose={onClose} title={`Migrate ${vm.name} (CT ${vm.vmid}) from ${vm.node}`} labelledBy="migrate-title"
      footer={(
        <>
          {!gate.allowed && <span id="migrate-gate" className={`mr-auto text-xs ${muted}`} data-testid="migrate-gate">{gate.reason}</span>}
          <button type="button" className={btnNeutral} onClick={onClose}>Cancel</button>
          {!blocked && (
            <SubmitButton type="button" className={`${btnPrimary} disabled:cursor-not-allowed disabled:opacity-50`} reason={why} reasonAt={!gate.allowed ? 'migrate-gate' : null}
              onBlocked={showWhy} disabled={busy} busy={busy || check?.state === 'checking'} onClick={submit} testid="migrate-submit">
              {busy ? 'Starting…' : !target ? 'Choose a target' : check?.state === 'checking' ? 'Checking…' : `Migrate to ${target}`}
            </SubmitButton>
          )}
        </>
      )}>
      <div className="space-y-5" data-testid="ct-migrate-dialog">
        <Section title="Target node" icon={Server} id="mig-target">
          <TargetNodes vm={vm} fleet={fleet} target={target} onTarget={setTarget} violationsFor={forNode} />
        </Section>

        {violations.length > 0 && !blocked && (
          <div role="alert" data-testid="placement-warning" className="space-y-2 rounded-xl bg-amber-50 p-4 text-sm text-amber-950 ring-1 ring-amber-300 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
            <p className="flex items-center gap-2 font-semibold"><AlertTriangle aria-hidden="true" className="h-5 w-5" />Moving to {target} breaks {violations.length === 1 ? 'an HA rule' : `${violations.length} HA rules`}</p>
            <ul className="list-disc space-y-1 pl-6">{violations.map((x) => <li key={x.rule}><span className="font-semibold">{x.rule}</span>: {x.message}</li>)}</ul>
            <label className="flex items-center gap-2 font-medium"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className={`h-4 w-4 accent-amber-700 ${focusRing}`} data-testid="ack-violation" />I understand</label>
          </div>
        )}

        {pre?.local_volumes?.length > 0 && (
          <Section title="What moves" icon={HardDrive} id="mig-disks">
            <div role="region" aria-labelledby="mig-disks" tabIndex={0} className={`overflow-x-auto rounded-xl ring-1 ring-slate-200 dark:ring-white/[0.08] ${focusRing}`} data-scroll-region="x">
              <table className="w-full text-left text-sm" data-testid="ct-migrate-volumes">
                <thead className={`bg-slate-50 text-xs uppercase tracking-wide dark:bg-white/[0.03] ${muted}`}><tr><th className="px-3 py-1.5 font-medium">Key</th><th className="px-2 font-medium">Volume</th><th className="hidden px-2 font-medium sm:table-cell">Snapshots</th><th className="hidden px-2 font-medium sm:table-cell">Status</th></tr></thead>
                <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
                  {pre.local_volumes.map((v) => (
                    <tr key={v.volid} data-testid={`volume-${v.key}`}>
                      <td className="whitespace-nowrap px-3 py-1.5 align-top font-mono sm:align-middle">{v.key}</td>
                      <td className="px-2 py-1.5 font-mono text-xs">
                        <span className="break-words">{v.volid}</span>
                        {/* narrow: the other two columns, under the name */}
                        <span className="mt-1 block space-y-1 sm:hidden">
                          {v.snapshots?.length > 0 && <span className="block">Snapshots: {v.snapshots.join(', ')}</span>}
                          <Chip>{v.shared ? 'Shared, stays' : 'Local, copied'}</Chip>
                        </span>
                      </td>
                      <td className="hidden px-2 font-mono text-xs sm:table-cell">{v.snapshots?.length ? v.snapshots.join(', ') : '—'}</td>
                      <td className="hidden whitespace-nowrap px-2 sm:table-cell"><Chip>{v.shared ? 'Shared, stays' : 'Local, copied'}</Chip></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>
        )}

        {target && gate.allowed && check && (
          <div data-testid="migrate-check" data-state={check.state} aria-live="polite" className={`flex gap-3 rounded-xl p-3 text-sm ring-1 ${blocked || (check.state === 'error' && !unsigned) ? RED : PLAIN}`}>
            {check.state === 'checking' && <Loader2 aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0 animate-spin motion-reduce:animate-none" />}
            {(blocked || (check.state === 'error' && !unsigned)) && <Ban aria-hidden="true" className="mt-0.5 h-5 w-5 shrink-0" />}
            <div className="min-w-0 space-y-1">
              {check.state === 'checking' && <p>Checking whether {vm.name} can move to {target}…</p>}
              {check.state === 'error' && <p>{check.error?.code === 'not_managed' ? '' : 'The check could not run: '}{String(check.error.message ?? check.error)}</p>}
              {unsigned && <SigninHere cid={currentCluster()} error={check.error} />}
              {blocked && (
                <>
                  <p className="font-semibold">{vm.name} cannot move to {target}</p>
                  <ul className="list-disc pl-5" data-testid="migrate-blockers">{check.blockers.map((b) => <li key={b}>{b}</li>)}</ul>
                  {blockerFix(check.blockers) && <p data-testid="migrate-fix">{blockerFix(check.blockers)}</p>}
                </>
              )}
              {pre && !blocked && <p className="font-medium" data-testid="ct-move-text">{moveText({ running: restarts, ha, seconds: secondsOk(allowed) ? allowed : '…', node: target })}</p>}
              {pre && !blocked && along.count > 0 && <p data-testid="moves-along">HA rules move these with it: {along.text}.</p>}
              {pre && !blocked && others.length > 0 && <p data-testid="ha-restart-note">{restartsText(restarts ? [self, ...others] : others)}</p>}
            </div>
          </div>
        )}
        {pre && restarts && !ha && !blocked && (
          <label className="flex flex-wrap items-center gap-2 text-sm">
            <span>Time to shut down (s)</span>
            <input value={allowed} onChange={(e) => setSeconds(e.target.value.replace(/\D/g, ''))} inputMode="numeric" maxLength={4} aria-invalid={badTime} data-testid="ct-migrate-timeout" className={`w-24 font-mono ${input}`} />
            {badTime && <span className="text-xs text-rose-700 dark:text-rose-300">1 to 3600.</span>}
          </label>
        )}
        {error && <p role="alert" data-testid="migrate-error" className="text-sm text-rose-700 dark:text-rose-300">{String(error.message ?? error)}</p>}
      </div>
    </Dialog>
  )
}
