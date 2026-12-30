// SPDX-License-Identifier: AGPL-3.0-or-later
// HA (OPS-01 §3): the cluster's HA status (quorum, CRM master, fencing, each node's LRM), the HA resources with their
// state and requested state, the rules (node-affinity, resource-affinity), and arm/disarm.
import { ArrowRightLeft, MoreHorizontal, Plus, Settings2, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react'
import { useId, useMemo, useState } from 'react'
import { Link, useOutletContext } from '../lib/router'
import ConfirmDialog from '../components/ConfirmDialog'
import Dialog from '../components/Dialog'
import { GatedButton, useWriteGate } from '../components/Gated'
import Menu from '../components/Menu'
import { HaConfirmDialog, HaRestartNote, useHaRestart } from '../components/ct/HaRestart'
import { HaMoveDialog, HaResourceDialog, autoRebalanceOf, describeRule, requestedOf } from '../components/VmOps'
import { Loading, MaintenanceBadge, NotInData, PageError, btnNeutral, btnPrimary, card, input, muted } from '../components/ui'
import { IS_LIVE, ops } from '../data'
import { invalidate } from '../lib/invalidate'
import { formatTimestamp } from '../lib/time'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { lrmOf } from './Nodes'

const done = (title) => { toast({ tone: 'ok', title }); invalidate({}) }
const kindOf = (g) => (g.type === 'lxc' ? 'ct' : 'vm')
const sidOf = (g) => `${kindOf(g)}:${g.vmid}`
const PROTO = IS_LIVE ? null : 'Prototype data: there is no cluster to change'

export default function Ha() {
  const fleet = useOutletContext()
  const resources = useAsync(() => (IS_LIVE ? ops.haResources() : Promise.resolve(null)), [])
  const [dialog, setDialog] = useState(null)
  const [auto, setAuto] = useState('all')  // BAL-01: filter on automatic rebalancing
  const gate = useWriteGate()
  const rowWhy = (r) => r ?? (gate.allowed ? null : gate.reason)
  const data = fleet.data
  const services = useMemo(() => (data?.haStatus ?? []).filter((h) => h.type === 'service'), [data])
  if (fleet.error) return <PageError error={fleet.error} />
  if (fleet.loading || !data) return <Loading />
  const quorum = data.haStatus.find((h) => h.type === 'quorum')
  const master = data.haStatus.find((h) => h.type === 'master')
  const fencing = data.haStatus.find((h) => h.type === 'fencing')
  const armed = fencing ? fencing['armed-state'] !== 'disarmed' : true
  const cfg = new Map((resources.data ?? []).map((r) => [r.sid, r]))
  const guestOf = (sid) => data.guests.find((g) => sidOf(g) === sid)
  const nameOf = (sid) => guestOf(sid)?.name ?? sid
  const notHa = data.guests.filter((g) => !g.template && !services.some((s) => s.sid === sidOf(g)))
  const online = data.nodes.filter((n) => n.status === 'online').map((n) => n.node)
  const autoOf = (s) => autoRebalanceOf({ ...s, ...cfg.get(s.sid) })
  const shown = services.filter((s) => auto === 'all' || (auto === 'yes') === autoOf(s))
  const keptOut = services.filter((s) => !autoOf(s)).length

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">High availability</h1>

      <section className={`space-y-3 p-5 ${card}`} data-testid="ha-status" aria-label="HA status">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mr-auto text-lg font-semibold">Status</h2>
          {armed ? (
            <GatedButton className={btnNeutral} testid="ha-disarm" reason={PROTO} onClick={() => setDialog({ kind: 'disarm' })} label="Disarm HA"
              tip="Stops HA from acting on the whole cluster (for cluster-wide maintenance); the watchdogs are released.">
              <ShieldAlert aria-hidden="true" className="h-4 w-4" />Disarm HA
            </GatedButton>
          ) : (
            <GatedButton className={btnPrimary} testid="ha-arm" reason={PROTO} onClick={() => setDialog({ kind: 'arm' })} label="Arm HA">
              <ShieldCheck aria-hidden="true" className="h-4 w-4" />Arm HA
            </GatedButton>
          )}
        </div>
        <dl className="grid grid-cols-1 gap-3 text-sm md:grid-cols-3">
          <div><dt className={`text-xs uppercase ${muted}`}>Quorum</dt><dd data-testid="ha-quorum">{quorum ? (quorum.quorate ? 'Quorate' : 'NOT quorate') : '—'}</dd></div>
          <div><dt className={`text-xs uppercase ${muted}`}>Manager (CRM)</dt><dd className="break-words">{master?.status ?? '—'}</dd></div>
          <div><dt className={`text-xs uppercase ${muted}`}>Fencing</dt><dd data-testid="ha-fencing">{fencing?.status ?? (armed ? 'armed' : 'disarmed')}</dd></div>
        </dl>
        <ul className="grid gap-2 text-sm md:grid-cols-2 xl:grid-cols-4" data-testid="ha-lrms">
          {data.nodes.map((n) => {
            const l = lrmOf(data.haStatus, n.node)
            return (
              <li key={n.node} className="rounded-lg p-2 ring-1 ring-inset ring-slate-200 dark:ring-white/10">
                <Link to={`/nodes/${n.node}`} className="font-mono font-medium hover:underline">{n.node}</Link> {l.maintenance && <MaintenanceBadge />}
                <span className={`block text-xs ${muted}`}>{l.lrm?.status ?? 'no LRM status'}</span>
              </li>
            )
          })}
        </ul>
      </section>

      <section className={`space-y-3 p-5 ${card}`} data-testid="ha-resources" aria-label="HA resources">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mr-auto text-lg font-semibold">Resources <span className={`text-sm font-normal ${muted}`}>{services.length}</span></h2>
          <label className="flex items-center gap-1.5 text-sm"><span className={muted}>Automatic rebalancing</span>
            <select value={auto} onChange={(e) => setAuto(e.target.value)} className={input} data-testid="ha-auto-filter">
              <option value="all">All ({services.length})</option>
              <option value="yes">May be moved ({services.length - keptOut})</option>
              <option value="no">Kept out ({keptOut})</option>
            </select></label>
          <GatedButton className={btnPrimary} testid="ha-add-resource" reason={PROTO ?? (notHa.length ? null : 'every guest is HA-managed')} onClick={() => setDialog({ kind: 'add' })} label="Add a guest to HA">
            <Plus aria-hidden="true" className="h-4 w-4" />Add guest
          </GatedButton>
        </div>
        <div className="overflow-x-auto" data-scroll-region="x">
          <table className="w-full text-left text-sm">
            <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1 pr-3">Resource</th><th className="pr-3">Node</th><th className="pr-3">State</th><th className="pr-3">Requested</th><th className="pr-3">Restart / relocate</th><th className="pr-3">Failback</th><th className="pr-3">Auto-rebalance</th><th className="pr-3">Comment</th><th /></tr></thead>
            <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
              {shown.map((s) => {
                const c = cfg.get(s.sid)
                const vmid = Number(s.sid.split(':')[1])
                const isVm = s.sid.startsWith('vm:')
                const vm = { vmid, name: nameOf(s.sid), node: s.node, status: guestOf(s.sid)?.status, kind: isVm ? 'vm' : 'ct' }
                const why = PROTO
                return (
                  <tr key={s.sid} data-testid="ha-resource-row" data-sid={s.sid}>
                    <td className="py-1.5 pr-3"><Link to={`/guests/${vmid}`} className="font-medium hover:underline">{vm.name}</Link> <span className={`font-mono text-xs ${muted}`}>{s.sid}</span></td>
                    <td className="pr-3 font-mono">{s.node}</td>
                    <td className={`pr-3 ${s.state === 'error' ? 'font-semibold text-rose-700 dark:text-rose-300' : ''}`}>{s.state}</td>
                    <td className="pr-3">{requestedOf(s)}</td>
                    <td className="pr-3 font-mono tabular-nums">{c?.max_restart ?? s.max_restart ?? 1} / {c?.max_relocate ?? s.max_relocate ?? 1}</td>
                    <td className="pr-3">{(c?.failback ?? s.failback ?? 1) ? 'yes' : 'no'}</td>
                    <td className="pr-3" data-testid="ha-auto-cell">{autoOf(s) ? 'may move' : 'kept out'}</td>
                    <td className="max-w-[14rem] truncate pr-3">{c?.comment ?? ''}</td>
                    <td className="whitespace-nowrap text-right">
                      {/* UI-02: the row's actions in one ⋯ menu; the same dialogs and reasons. */}
                      <Menu label={`Actions for ${vm.name}`} iconOnly icon={MoreHorizontal} caret={false} align="right" width="w-56" testid="ha-row-menu" entries={[
                        { id: 'change', label: 'Change…', icon: Settings2, testid: 'ha-row-change', reason: rowWhy(why), effect: 'Requested state, restart and relocate limits, failback, automatic rebalancing, comment.', onSelect: () => setDialog({ kind: 'change', vm, svc: { ...s, ...c } }) },
                        { id: 'move', label: 'Move…', icon: ArrowRightLeft, testid: 'ha-row-move', reason: rowWhy(why), effect: isVm ? 'HA migrates or relocates it to another node.' : 'HA moves it to another node. A running container restarts.', onSelect: () => setDialog({ kind: 'move', vm, nodes: online.filter((n) => n !== s.node) }) },
                        { separator: true },
                        { id: 'remove', label: 'Remove from HA…', icon: Trash2, danger: true, testid: 'ha-row-remove', reason: rowWhy(why), effect: `HA stops managing it; the ${isVm ? 'VM' : 'container'} keeps running.`, onSelect: () => setDialog({ kind: 'remove', vm }) },
                      ]} />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className={`space-y-3 p-5 ${card}`} data-testid="ha-rules" aria-label="HA rules">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mr-auto text-lg font-semibold">Rules <span className={`text-sm font-normal ${muted}`}>{data.haRules.length}</span></h2>
          <GatedButton className={btnPrimary} testid="ha-add-rule" reason={PROTO} onClick={() => setDialog({ kind: 'rule' })} label="New rule"><Plus aria-hidden="true" className="h-4 w-4" />New rule</GatedButton>
        </div>
        {data.haRules.length === 0 ? <p className={muted}>No rules: HA places guests by load only.</p> : (
          <ul className="divide-y divide-slate-100 text-sm dark:divide-white/[0.06]">
            {data.haRules.map((r) => (
              <li key={r.rule} id={`rule-${r.rule}`} data-testid="ha-rule-row" data-rule={r.rule} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <span className="font-mono font-medium">{r.rule}</span>
                <span className="rounded-md bg-slate-100 px-1.5 text-xs dark:bg-white/5">{r.type}</span>
                <span className="min-w-0 flex-1">{describeRule(r)}{r.comment ? <span className={muted}> · {r.comment}</span> : null}</span>
                {r.disable ? <span className="text-xs font-semibold text-amber-800 dark:text-amber-300">disabled</span> : null}
                <Menu label={`Actions for rule ${r.rule}`} iconOnly icon={MoreHorizontal} caret={false} align="right" width="w-48" testid="ha-rule-menu" entries={[
                  { id: 'edit', label: 'Edit…', icon: Settings2, testid: 'ha-rule-edit', reason: rowWhy(PROTO), onSelect: () => setDialog({ kind: 'rule', rule: r }) },
                  { id: 'delete', label: 'Delete…', icon: Trash2, danger: true, testid: 'ha-rule-delete', reason: rowWhy(PROTO), onSelect: () => setDialog({ kind: 'rule-delete', rule: r }) },
                ]} />
              </li>
            ))}
          </ul>
        )}
      </section>

      {!IS_LIVE && <NotInData>HA changes need the API; the example data show the status and rules as they were.</NotInData>}
      {resources.data == null && IS_LIVE && resources.error && <PageError error={resources.error} />}

      {dialog?.kind === 'add' && <AddResourceDialog guests={notHa} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'change' && <HaResourceDialog sid={`${dialog.vm.kind}:${dialog.vm.vmid}`} vm={dialog.vm} svc={dialog.svc} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'move' && <HaMoveDialog sid={`${dialog.vm.kind}:${dialog.vm.vmid}`} vm={dialog.vm} nodes={dialog.nodes} fleet={data} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'remove' && (
        <HaConfirmDialog title={`Remove ${dialog.vm.name} from HA?`} confirmLabel="Remove from HA"
          summary={<p>HA stops watching it; rules naming it lose it too. The {dialog.vm.kind === 'ct' ? 'container' : 'VM'} itself is not changed.</p>}
          onConfirm={async (ack) => { await ops.haRemove(`${dialog.vm.kind}:${dialog.vm.vmid}`, { purge: true, ...ack }); done(`Removed ${dialog.vm.name} from HA`) }} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === 'rule' && <RuleDialog rule={dialog.rule} guests={data.guests} services={services} nodes={data.nodes.map((n) => n.node)} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'rule-delete' && (
        <RuleDeleteDialog rule={dialog.rule} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === 'arm' && (
        <HaConfirmDialog title="Arm HA?" danger={false} confirmLabel="Arm HA" summary={<p>HA acts again: watchdogs armed, failed nodes fenced, guests recovered.</p>}
          onConfirm={async (ack) => { await ops.haArm(ack); done('HA armed') }} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === 'disarm' && <DisarmDialog cluster={data.cluster} onClose={() => setDialog(null)} />}
      {master?.timestamp && <p className={`text-xs ${muted}`}>CRM status as of {formatTimestamp(master.timestamp)}.</p>}
    </div>
  )
}

function DisarmDialog({ cluster, onClose }) {
  const [mode, setMode] = useState('freeze')
  return (
    <ConfirmDialog title="Disarm HA for the whole cluster?" confirmName={cluster} confirmLabel="Disarm HA" testid="ha-disarm-dialog"
      summary={<><p>HA stops acting everywhere: no fencing, no recovery, no restarts. For cluster-wide maintenance (e.g. a switch reboot) only.</p><p>Arm it again afterwards.</p></>}
      onConfirm={async () => { await ops.haDisarm({ resource_mode: mode, confirm: cluster }); done('HA disarmed') }} onClose={onClose}>
      <fieldset className="space-y-1">
        <legend className="font-medium">HA resources meanwhile</legend>
        <label className="flex gap-2"><input type="radio" checked={mode === 'freeze'} onChange={() => setMode('freeze')} />Freeze: keep their state; nothing changes them</label>
        <label className="flex gap-2"><input type="radio" checked={mode === 'ignore'} onChange={() => setMode('ignore')} />Ignore: HA forgets their state; they can be started and stopped by hand</label>
      </fieldset>
    </ConfirmDialog>
  )
}

function AddResourceDialog({ guests, onClose }) {
  const first = guests[0]
  if (!first) return null
  return <HaResourceDialog sid={sidOf(first)} vm={{ vmid: first.vmid, name: first.name, node: first.node, status: first.status, kind: kindOf(first) }} choices={guests} onClose={onClose} />
}

/** Does a rule's list of resources name a container? */
const namesCt = (sids) => [...sids].some((s) => s.startsWith('ct:'))
const sidsOf = (rule) => String(rule?.resources ?? '').split(',').map((x) => x.trim()).filter(Boolean)

function RuleDeleteDialog({ rule, onClose }) {
  return (
    <HaConfirmDialog says={namesCt(sidsOf(rule))} title={`Delete rule ${rule.rule}?`} confirmLabel="Delete rule" testid="rule-delete-dialog" summary={<p>{describeRule(rule)}: HA stops applying this.</p>}
      onConfirm={async (ack) => { await ops.ruleRemove(rule.rule, ack); done(`Deleted rule ${rule.rule}`) }} onClose={onClose} />
  )
}

/** Create or change a rule. Node affinity: resources, nodes (with priorities), strict, positive/negative. Resource affinity: resources, together/apart. */
function RuleDialog({ rule = null, services, nodes, onClose }) {
  const id = useId()
  const [type, setType] = useState(rule?.type ?? 'node-affinity')
  const [name, setName] = useState(rule?.rule ?? '')
  const [res, setRes] = useState(() => new Set(sidsOf(rule)))
  const [prio, setPrio] = useState(() => Object.fromEntries(String(rule?.nodes ?? '').split(',').filter(Boolean).map((n) => { const [k, v] = n.split(':'); return [k, v ?? ''] })))
  const [affinity, setAffinity] = useState(rule?.affinity ?? (rule?.type === 'resource-affinity' ? 'positive' : 'positive'))
  const [strict, setStrict] = useState(!!rule?.strict)
  const [disable, setDisable] = useState(!!rule?.disable)
  const [comment, setComment] = useState(rule?.comment ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const sids = services.map((s) => s.sid)
  // LXC-01: a container that the rule names, or named until now (HA may move it when it is taken out): said from the start. Which
  // containers it moves, also ones that the rule does not name, is the API's to say: it asks, and only then the restart is accepted.
  const saysRestart = namesCt(res) || namesCt(sidsOf(rule))
  const restart = useHaRestart(false, JSON.stringify([type, [...res], prio, affinity, strict, disable]))
  const toggle = (set, v) => { const n = new Set(set); if (n.has(v)) n.delete(v); else n.add(v); return n }
  const submit = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    const body = { type, resources: [...res], affinity, ...(comment ? { comment } : {}), disable, ...restart.body }
    if (type === 'node-affinity') {
      body.nodes = Object.entries(prio).filter(([, v]) => v !== null).map(([node, p]) => (p === '' ? { node } : { node, priority: Number(p) }))
      body.strict = strict
    }
    try {
      await restart.guard(() => (rule ? ops.ruleUpdate(rule.rule, { ...body, ...(rule.digest ? { digest: rule.digest } : {}) }) : ops.ruleAdd({ rule: name, ...body })))
      done(rule ? `Changed rule ${rule.rule}` : `Created rule ${name}`)
      onClose()
    } catch (err) { setError(err) } finally { setBusy(false) }
  }
  return (
    <Dialog open wide onClose={onClose} title={rule ? `Rule ${rule.rule}` : 'New HA rule'} labelledBy={`${id}-t`}
      footer={<><button type="button" className={btnNeutral} onClick={onClose}>Cancel</button><button type="submit" form={id} className={btnPrimary} disabled={busy} data-testid="rule-save">{busy ? 'Saving…' : 'Save rule'}</button></>}>
      <form id={id} onSubmit={submit} className="space-y-4 text-sm" data-testid="rule-dialog">
        {!rule && (
          <label className="block space-y-1"><span>Rule ID (a letter first; letters, digits, - and _)</span>
            <input value={name} onChange={(e) => setName(e.target.value)} className={`w-full font-mono ${input}`} data-testid="rule-id" maxLength={128} /></label>
        )}
        <fieldset className="flex gap-4" disabled={!!rule}>
          <legend className="sr-only">Type</legend>
          <label className="flex gap-2"><input type="radio" checked={type === 'node-affinity'} onChange={() => setType('node-affinity')} />Node affinity (where they run)</label>
          <label className="flex gap-2"><input type="radio" checked={type === 'resource-affinity'} onChange={() => setType('resource-affinity')} />Resource affinity (together or apart)</label>
        </fieldset>
        <fieldset>
          <legend className="font-medium">HA resources</legend>
          <div className="mt-1 grid max-h-40 grid-cols-2 gap-1 overflow-y-auto sm:grid-cols-4" data-scroll-region="y">
            {sids.map((s) => <label key={s} className="flex gap-1.5"><input type="checkbox" checked={res.has(s)} onChange={() => setRes((x) => toggle(x, s))} />{s}</label>)}
          </div>
        </fieldset>
        {(saysRestart || restart.shown) && <HaRestartNote may names={restart.named} />}
        {type === 'node-affinity' ? (
          <>
            <fieldset>
              <legend className="font-medium">Nodes and priority (higher wins; blank = 0)</legend>
              <div className="mt-1 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {nodes.map((n) => (
                  <label key={n} className="flex items-center gap-1.5">
                    <input type="checkbox" checked={n in prio} onChange={() => setPrio((p) => { const q = { ...p }; if (n in q) delete q[n]; else q[n] = ''; return q })} />{n}
                    {n in prio && <input value={prio[n]} onChange={(e) => setPrio((p) => ({ ...p, [n]: e.target.value.replace(/\D/g, '') }))} className={`w-14 ${input}`} aria-label={`Priority of ${n}`} />}
                  </label>
                ))}
              </div>
            </fieldset>
            <label className="flex gap-2"><input type="checkbox" checked={strict} onChange={(e) => setStrict(e.target.checked)} />Strict: only on these nodes (otherwise HA may use others when these are down)</label>
            <fieldset className="flex gap-4"><label className="flex gap-2"><input type="radio" checked={affinity !== 'negative'} onChange={() => setAffinity('positive')} />Run on these</label><label className="flex gap-2"><input type="radio" checked={affinity === 'negative'} onChange={() => setAffinity('negative')} />Keep off these</label></fieldset>
          </>
        ) : (
          <fieldset className="flex gap-4"><label className="flex gap-2"><input type="radio" checked={affinity === 'positive'} onChange={() => setAffinity('positive')} />Together (same node)</label><label className="flex gap-2"><input type="radio" checked={affinity === 'negative'} onChange={() => setAffinity('negative')} />Apart (different nodes)</label></fieldset>
        )}
        <label className="flex gap-2"><input type="checkbox" checked={disable} onChange={(e) => setDisable(e.target.checked)} />Disabled (kept, not applied)</label>
        <label className="block space-y-1"><span>Comment</span><input value={comment} onChange={(e) => setComment(e.target.value)} className={`w-full ${input}`} maxLength={4096} /></label>
        {restart.holds(error) && <p role="alert" className="text-rose-700 dark:text-rose-300">{String(error.message ?? error)}</p>}
      </form>
    </Dialog>
  )
}
