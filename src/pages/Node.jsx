// SPDX-License-Identifier: AGPL-3.0-or-later
// One node (OPS-01 §2): summary, charts, its virtual machines with their HA facts (UI-04), maintenance mode, reboot and
// shut down, disks with SMART health, pending updates, subscription, repositories (UI-05: a table of the configured
// entries, each Proxmox warning on its entry) and network. Maintenance mode says
// which nodes Proxmox's rules allow each HA guest to move to (Proxmox picks one when it happens) and then follows the
// guests until the node is empty.
import { ChevronRight, Power, RotateCw, Server, Wrench } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useOutletContext, useParams, useSearchParams } from '../lib/router'
import { AlertBadge } from '../components/Alerts'
import ConfirmDialog from '../components/ConfirmDialog'
import NodeFirewall from '../components/fw/NodeFirewall'
import NodeGuests from '../components/NodeGuests'
import NodeRepos from '../components/NodeRepos'
import { useWriteGate } from '../components/Gated'
import Menu from '../components/Menu'
import VmCharts from '../components/VmCharts'
import { Loading, MaintenanceBadge, NotInData, PageError, StatusBadge, btnNeutral, card, focusRing, muted } from '../components/ui'
import { IS_LIVE, ops } from '../data'
import { formatBytes, formatDuration, formatPct } from '../lib/format'
import { invalidate } from '../lib/invalidate'
import { disksHint, listState, notAvailableText, partError, rrdPoints } from '../lib/nodeDetail'
import { lacks } from '../lib/may'
import { maintenanceBlocks, maintenanceSummary, notHaRunning } from '../lib/nodeGuests'
import { formatTimestamp } from '../lib/time'
import { toast } from '../lib/toasts'
import { useAsync } from '../lib/useAsync'
import { useMay } from '../lib/useMay'
import { usePolling } from '../lib/usePolling'
import { lrmOf } from './Nodes'

const TIMEFRAMES = [{ id: 'hour', label: '1 h' }, { id: 'day', label: '24 h' }, { id: 'week', label: '7 d' }]

function Section({ title, children, testid, aside }) {
  return (
    <section className={`space-y-3 p-5 ${card}`} data-testid={testid} aria-label={title}>
      <div className="flex flex-wrap items-center gap-2"><h2 className="mr-auto text-lg font-semibold">{title}</h2>{aside}</div>
      {children}
    </section>
  )
}

/** UI-05 re-review R1: a part the API could not get or read, said so (lib/nodeDetail.js). */
const NotAvailable = ({ error, what, hint }) => <p className={`text-sm ${muted}`} data-testid="not-available">{notAvailableText(error, what, hint)}</p>

// UI-06: the count only.
export const UpdatesLine = ({ count }) => (
  <p className="text-sm" data-testid="updates-line"><span className="font-semibold tabular-nums">{count}</span> package update{count === 1 ? '' : 's'} pending</p>
)

const Row = ({ k, children }) => (
  <div className="min-w-0"><dt className={`text-xs uppercase ${muted}`}>{k}</dt><dd className="break-words">{children ?? '—'}</dd></div>
)

export default function Node() {
  const fleet = useOutletContext()
  const { node } = useParams()
  const [timeframe, setTimeframe] = useState('hour')
  const [dialog, setDialog] = useState(null)
  // LXC-01: the page stays mounted from one node to the next; a dialog is the node's it was opened for
  const [shownNode, setShownNode] = useState(node)
  if (shownNode !== node) {
    setShownNode(node)
    setDialog(null)
  }
  const gate = useWriteGate()
  const mayNode = useMay(gate.allowed ? `nodes/${node}` : null)
  const mayCluster = useMay(gate.allowed ? 'cluster' : null)
  const detail = useAsync(() => (IS_LIVE ? ops.nodeDetail(node) : Promise.resolve(null)), [node])
  const rrd = usePolling(() => (IS_LIVE ? ops.nodeRrd(node, timeframe) : Promise.resolve(null)), [node, timeframe], IS_LIVE ? 60_000 : null)
  const lrm = fleet.data ? lrmOf(fleet.data.haStatus, node) : { maintenance: false }
  // While in maintenance mode (or just asked for it): follow the plan every 5 s until the node is empty.
  const plan = usePolling(() => (IS_LIVE ? ops.maintenancePlan(node) : Promise.resolve(null)), [node], IS_LIVE ? 5_000 : null)

  // CLU-01: the cluster view's node menu opens this page with ?do=maint-on|maint-off|reboot|shutdown: the same dialog,
  // the same confirmation and follow-up as the Node ▾ menu, once, only when that item is allowed here.
  const [params, setParams] = useSearchParams()
  const want = params.get('do')
  const ready = !!fleet.data && !plan.loading
  useEffect(() => {
    if (!want || !ready) return
    setParams((p) => { p.delete('do'); return p }, { replace: true })
    const nd = fleet.data.nodes.find((x) => x.node === node)
    const maint = plan.data?.maintenance ?? lrmOf(fleet.data.haStatus, node).maintenance
    if (!nd || nd.status !== 'online' || !gate.allowed || !IS_LIVE) return
    if (want === 'maint-on' && !maint) setDialog('maint-on')
    else if (want === 'maint-off' && maint) setDialog('maint-off')
    else if (want === 'reboot' || want === 'shutdown') setDialog(want)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [want, ready, gate.allowed])

  if (fleet.error) return <PageError error={fleet.error} />
  if (fleet.loading || !fleet.data) return <Loading />
  const n = fleet.data.nodes.find((x) => x.node === node)
  if (!n) return <div className="space-y-2"><h1 className="text-xl font-semibold">No node {node}</h1><Link className="underline" to="/nodes">Back to nodes</Link></div>
  const d = detail.data
  const st = d?.status && !d.status.error ? d.status : null
  const online = n.status === 'online'
  const guests = fleet.data.guests.filter((g) => g.node === node && !g.template)
  const hasCt = fleet.data.guests.some((g) => g.node === node && g.type === 'lxc')  // LXC-01
  const services = fleet.data.haStatus.filter((h) => h.type === 'service' && h.node === node)
  const maintenance = plan.data?.maintenance ?? lrm.maintenance
  const { points, error: rrdUnreadable } = rrdPoints(rrd.data)
  const offline = online ? null : `${node} is offline`
  const nodeWhy = (r) => offline ?? r ?? (gate.allowed ? null : gate.reason)

  return (
    <div className="space-y-6">
      <nav aria-label="Breadcrumb" className={`flex items-center gap-1 text-sm ${muted}`}>
        <Link to="/nodes" className={`rounded hover:underline ${focusRing}`}>Nodes</Link>
        <ChevronRight aria-hidden="true" className="h-4 w-4" />
        <span aria-current="page" className="font-mono">{node}</span>
      </nav>
      <header className={`space-y-2.5 px-4 py-3 ${card}`} data-testid="node-header">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <h1 className="font-mono text-xl font-semibold">{node}</h1>
          <StatusBadge status={online ? 'running' : 'stopped'} label={online ? 'Online' : 'Offline'} />
          {maintenance && <MaintenanceBadge />}
          <AlertBadge node={node} />
          <span className="text-sm">LRM <span className="font-medium">{lrm.state ?? 'unknown'}</span></span>
          <span className={`text-sm ${muted}`}>{guests.filter((g) => g.status === 'running').length} of {guests.length} guests running · {services.length} HA</span>
        </div>
        <div role="toolbar" aria-label="Node actions" className="flex flex-wrap gap-2">
          {/* UI-02: one Node ▾ menu. The items keep their testids; the reasons (offline, example data, viewer) are the same. */}
          <Menu label="Node" icon={Server} testid="menu-node" width="w-72" tip="Node: maintenance mode, reboot, shut down" entries={[
            { id: 'maint', label: maintenance ? 'End maintenance…' : 'Maintenance mode…', icon: Wrench, testid: 'maintenance-toggle',
              reason: nodeWhy(IS_LIVE ? null : 'Prototype data: there is no cluster to change') ?? lacks(mayCluster, 'cluster', 'maintenance'),
              effect: maintenance ? 'Ends maintenance mode: HA may move guests back (failback).' : 'HA moves its guests to other nodes and keeps new ones away.',
              onSelect: () => setDialog(maintenance ? 'maint-off' : 'maint-on') },
            { separator: true },
            { id: 'reboot', label: 'Reboot node…', icon: RotateCw, testid: 'node-reboot', reason: nodeWhy(IS_LIVE ? null : 'Prototype data') ?? lacks(mayNode, 'node', 'reboot'),
              effect: 'Reboots the host; its running guests go down with it unless they were moved.', onSelect: () => setDialog('reboot') },
            { id: 'shutdown', label: 'Shut down node…', icon: Power, testid: 'node-shutdown', danger: true, reason: nodeWhy(IS_LIVE ? null : 'Prototype data') ?? lacks(mayNode, 'node', 'shutdown'),
              effect: 'Powers the host off; someone has to turn it on again.', onSelect: () => setDialog('shutdown') },
          ]} />
        </div>
        {maintenance && plan.data && (
          <p data-testid="maintenance-progress" className="rounded-lg bg-amber-50 p-3 text-sm text-amber-950 ring-1 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-100 dark:ring-amber-400/30">
            {plan.data.disarmed ? 'HA is disarmed: Proxmox ignores maintenance requests; HA moves nothing.' : plan.data.empty ? `${node} has no started HA guests left: it is ready for a reboot or shutdown.` : `Waiting for HA to move ${plan.data.remaining.length}: ${plan.data.remaining.join(', ')}.`}
          </p>
        )}
      </header>

      {!IS_LIVE && <NotInData>Node details, charts, disks and updates come from the API: the example data do not have them.</NotInData>}
      {detail.error && <PageError error={detail.error} />}

      {IS_LIVE && (
        <>
          <Section title="Summary" testid="node-summary">
            {st ? (
              <dl className="grid grid-cols-2 gap-4 text-sm md:grid-cols-4">
                <Row k="CPU">{st.cpuinfo ? `${st.cpuinfo.model} · ${st.cpuinfo.cpus} threads` : null}</Row>
                <Row k="CPU use">{formatPct(st.cpu)} · load {Array.isArray(st.loadavg) ? st.loadavg.join(' ') : '—'}</Row>
                <Row k="Memory">{st.memory ? `${formatBytes(st.memory.used)} of ${formatBytes(st.memory.total)}` : null}</Row>
                <Row k="Swap">{st.swap ? `${formatBytes(st.swap.used)} of ${formatBytes(st.swap.total)}` : null}</Row>
                <Row k="Root disk">{st.rootfs ? `${formatBytes(st.rootfs.used)} of ${formatBytes(st.rootfs.total)}` : null}</Row>
                <Row k="Uptime">{formatDuration(st.uptime)}</Row>
                <Row k="Proxmox VE">{st.pveversion}</Row>
                <Row k="Kernel">{st['current-kernel']?.release ?? st.kversion}</Row>
              </dl>
            ) : detail.loading ? <Loading /> : <p className={muted}>Not available{d?.status?.error ? ` (${d.status.error})` : ''}.</p>}
          </Section>

          <section aria-labelledby="node-perf" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 id="node-perf" className="text-lg font-semibold">Performance</h2>
              <div role="radiogroup" aria-label="Time range" className="inline-flex rounded-lg bg-slate-200 p-0.5 dark:bg-well dark:ring-1 dark:ring-white/10">
                {TIMEFRAMES.map((t) => (
                  <button key={t.id} type="button" role="radio" aria-checked={timeframe === t.id} onClick={() => setTimeframe(t.id)}
                    className={`rounded-md px-3 py-1 text-sm font-medium ${focusRing} ${timeframe === t.id ? 'bg-cobalt text-white shadow' : 'text-slate-700 dark:text-slate-300'}`}>{t.label}</button>
                ))}
              </div>
            </div>
            {rrd.loading && !rrd.data ? <Loading /> : rrd.error ? <PageError error={rrd.error} /> : rrdUnreadable ? <PageError error={rrdUnreadable} /> : <VmCharts rrd={points} compact subject="node" none="No data yet" />}
          </section>

          <Section title={hasCt ? 'Virtual machines and containers' : 'Virtual machines'} testid="node-ha" aside={<Link to="/ha" className="text-sm underline-offset-2 hover:underline">HA page</Link>}>
            {plan.data ? <NodeGuests rows={plan.data.guests} /> : plan.error ? <PageError error={plan.error} /> : <Loading />}
          </Section>

          <Section title="Disks" testid="node-disks">
            {listState(d?.disks, detail.loading) === 'error' ? <NotAvailable error={partError(d.disks)} hint={disksHint(partError(d.disks))} />
              : listState(d?.disks, detail.loading) === 'loading' ? <Loading />
              : listState(d?.disks, detail.loading) === 'missing' ? <NotAvailable /> : (
              <div className={`overflow-x-auto ${focusRing}`} data-scroll-region="x" role="region" aria-label="Disks table" tabIndex={0}>
                <table className="w-full text-left text-sm">
                  <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1 pr-3">Device</th><th className="pr-3">Model</th><th className="pr-3">Type</th><th className="pr-3">Size</th><th className="pr-3">SMART</th><th className="pr-3">Wear</th><th>Used for</th></tr></thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
                    {d.disks.map((k) => (
                      <tr key={k.devpath} data-testid="disk-row">
                        <td className="py-1.5 pr-3 font-mono">{k.devpath}</td><td className="pr-3">{k.model}</td><td className="pr-3">{k.type}</td>
                        <td className="pr-3 font-mono tabular-nums">{formatBytes(k.size)}</td>
                        <td className={`pr-3 font-medium ${k.health && k.health !== 'PASSED' && k.health !== 'OK' ? 'text-rose-700 dark:text-rose-300' : ''}`}>{k.health ?? '—'}</td>
                        <td className="pr-3">{k.wearout != null && k.wearout !== 'N/A' ? `${100 - Number(k.wearout)}% used` : '—'}</td>
                        <td>{k.used ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          <Section title="Updates" testid="node-updates">
            {partError(d?.updates) ? <NotAvailable error={partError(d.updates)} /> : d?.updates ? (
              <>
                <UpdatesLine count={d.updates.count} />
                <ul className="max-h-60 overflow-y-auto text-sm" data-scroll-region="y">
                  {d.updates.packages.map((u) => <li key={u.Package} className="font-mono text-xs">{u.Package} {u.OldVersion} → {u.Version}</li>)}
                </ul>
              </>
            ) : detail.loading ? <Loading /> : <NotAvailable />}
          </Section>

          {/* UI-05: full width, the repositories are a seven-column table */}
          <Section title="Subscription and repositories" testid="node-subscription">
            {d?.subscription && !d.subscription.error ? (
              <dl className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
                <Row k="Subscription">{d.subscription.status}{d.subscription.level ? ` (${d.subscription.level})` : ''}</Row>
                <Row k="Next due">{d.subscription.nextduedate}</Row>
                <Row k="Checked">{d.subscription.checktime ? formatTimestamp(d.subscription.checktime) : null}</Row>
              </dl>
            ) : partError(d?.subscription) ? <NotAvailable what="Subscription" error={partError(d.subscription)} /> : null}
            {partError(d?.repositories) ? <NotAvailable what="Repositories" error={partError(d.repositories)} />
              : d?.repositories ? <NodeRepos repositories={d.repositories} /> : detail.loading ? <Loading /> : <NotAvailable />}
          </Section>

          <Section title="Network" testid="node-network" aside={<Link to={`/network/nodes?node=${node}`} className="text-sm underline-offset-2 hover:underline">Network page</Link>}>
            {listState(d?.network, detail.loading) === 'error' ? <NotAvailable error={partError(d.network)} />
              : listState(d?.network, detail.loading) === 'loading' ? <Loading />
              : listState(d?.network, detail.loading) === 'missing' ? <NotAvailable /> : (
              <div className={`overflow-x-auto ${focusRing}`} data-scroll-region="x" role="region" aria-label="Network table" tabIndex={0}>
                <table className="w-full text-left text-sm">
                  <thead className={`text-xs uppercase ${muted}`}><tr><th className="py-1 pr-3">Interface</th><th className="pr-3">Type</th><th className="pr-3">Active</th><th className="pr-3">Address</th><th className="pr-3">Ports / slaves</th><th>Comment</th></tr></thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
                    {d.network.map((x) => (
                      <tr key={x.iface}><td className="py-1.5 pr-3 font-mono">{x.iface}</td><td className="pr-3">{x.type}</td><td className="pr-3">{x.active ? 'yes' : 'no'}</td>
                        <td className="pr-3 font-mono">{x.cidr ?? x.address ?? ''}</td><td className="pr-3">{x.bridge_ports ?? x.slaves ?? ''}</td><td>{x.comments ?? ''}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
        </>
      )}

      {/* FW-01: also with the example data, which have the firewall */}
      <Section title="Firewall" testid="node-firewall"><NodeFirewall node={node} /></Section>

      {dialog === 'maint-on' && <MaintenanceOnDialog key={node} node={node} plan={plan.data?.node === node ? plan.data : null} error={plan.error} onClose={() => setDialog(null)} />}
      {dialog === 'maint-off' && (
        <ConfirmDialog title={`End maintenance mode on ${node}?`} danger={false} confirmLabel="End maintenance mode" testid="maintenance-dialog"
          summary={fleet.data.haStatus.some((h) => h.type === 'service' && String(h.sid).startsWith('ct:'))
            ? <><p>{node} takes guests again.</p><p data-testid="maintenance-back">HA moves guests back; a running container restarts again.</p></>
            : <p>{node} takes guests again; with failback on, HA moves guests that prefer it back.</p>}
          onConfirm={() => switchMaintenance(node, false)} onClose={() => setDialog(null)} />
      )}
      {(dialog === 'reboot' || dialog === 'shutdown') && <NodePowerDialog node={node} command={dialog} maintenance={maintenance} plan={plan.data} onClose={() => setDialog(null)} />}
    </div>
  )
}

async function switchMaintenance(node, on) {
  await ops.setMaintenance(node, on)
  toast({ tone: 'ok', title: on ? `Maintenance mode requested for ${node}` : `Maintenance mode ended on ${node}`, body: on ? 'HA moves the guests; this page follows them.' : undefined })
  invalidate({ node })
}

/** Turn maintenance mode on. LXC-01: only once the plan is read, since it says who restarts; and not while a container cannot move. */
function MaintenanceOnDialog({ node, plan, error, onClose }) {
  const blocks = plan ? maintenanceBlocks(plan.guests) : []
  const reason = !plan ? (error ? 'What moves could not be read.' : `Reading what moves off ${node}…`) : blocks.length ? 'A container cannot move (see above).' : null
  return (
    <ConfirmDialog title={`Maintenance mode for ${node}?`} danger={false} confirmLabel="Turn on maintenance mode" testid="maintenance-dialog" reason={reason}
      summary={<p>The HA manager moves the started HA guests off {node} and starts none there until maintenance ends. Guests that are not HA-managed stay where they are.</p>}
      onConfirm={() => switchMaintenance(node, true)} onClose={onClose}>
      {!plan && error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300" data-testid="maintenance-unread">What moves could not be read: {String(error.message ?? error)}. It is read again every few seconds.</p>}
      {blocks.length > 0 && (
        <div role="alert" data-testid="maintenance-blocked" className="space-y-2 rounded-xl bg-rose-50 p-3 text-sm text-rose-950 ring-1 ring-rose-300 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30">
          <p className="font-semibold">Maintenance mode cannot be turned on for {node}</p>
          {blocks.map((b) => <p key={b.sid}>{b.why} {b.fix}</p>)}
        </div>
      )}
      {plan && !blocks.length && <p className="text-sm" data-testid="maintenance-plan">{maintenanceSummary(plan.guests, plan).join('; ') || 'No guests to move.'}</p>}
    </ConfirmDialog>
  )
}

function NodePowerDialog({ node, command, maintenance, plan, onClose }) {
  const [ignoreHa, setIgnoreHa] = useState(false)
  const [haBlock, setHaBlock] = useState(null)
  const verb = command === 'reboot' ? 'Reboot' : 'Shut down'
  const alone = plan?.only_node === true // PWR-01: nothing can move, so no maintenance mode and no "anyway"
  const here = alone ? plan.guests.filter((g) => !g.template && g.status === 'running') : []
  return (
    <ConfirmDialog title={`${verb} ${node}?`} confirmName={node} confirmLabel={`${verb} ${node}`} testid="node-power-dialog"
      summary={(
        <>
          <p>{command === 'reboot' ? `${node} restarts; it is gone for a few minutes.` : `${node} powers off and stays off until someone turns it on.`} Guests still running on it stop.</p>
          {alone && <p data-testid="power-only-node">{node} is the only node: its guests cannot move to another node.</p>}
          {here.length > 0 && <p data-testid="power-running">Running here: {here.map((g) => g.name ?? g.vmid).join(', ')}.</p>}
          {!alone && !maintenance && <p>Turn on maintenance mode first so HA moves its guests away; the API refuses while started HA guests run here.</p>}
          {!alone && maintenance && plan?.remaining?.length > 0 && <p>Maintenance mode is on, but HA is still moving {plan.remaining.join(', ')}; the API refuses until the node is empty.</p>}
          {!alone && plan && notHaRunning(plan.guests).length > 0 && <p data-testid="power-not-ha">Not HA-managed and running here: {notHaRunning(plan.guests).map((g) => g.name ?? g.vmid).join(', ')}.</p>}
        </>
      )}
      onConfirm={async () => {
        try {
          await ops.nodePower(node, { command, confirm: node, ...(ignoreHa ? { ignore_ha: true } : {}) })
        } catch (e) {
          if (e?.code === 'ha_guests_running' || e?.code === 'still_moving') setHaBlock(e.body?.sids ?? [])
          throw e
        }
        toast({ tone: 'ok', title: `${verb} of ${node} requested` })
        invalidate({ node })
      }} onClose={onClose}>
      {haBlock && !alone && (
        <label className="flex gap-2 rounded-lg bg-rose-50 p-2 text-rose-950 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-100 dark:ring-rose-400/30">
          <input type="checkbox" checked={ignoreHa} onChange={(e) => setIgnoreHa(e.target.checked)} data-testid="node-ignore-ha" />
          <span>{verb} anyway: HA will fence or recover {haBlock.join(', ')} the hard way.</span>
        </label>
      )}
    </ConfirmDialog>
  )
}
