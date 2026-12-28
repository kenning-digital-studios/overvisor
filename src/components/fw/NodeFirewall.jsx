// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the Firewall section of the node page: does the node filter and if not why, backend, services, options, its own rules,
// and the cluster rules as they apply there. Read only, from GET /firewall.
import { useState } from 'react'
import { IS_LIVE, getFirewall } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { BACKENDS, isInactive, nodeRuleStatus, nodeStatus, partWhy } from '../../lib/firewall'
import { useOutletContext } from '../../lib/router'
import { formatTimestamp } from '../../lib/time'
import { usePolling } from '../../lib/usePolling'
import { muted } from '../ui'
import { Options } from './Lists'
import { Freshness, InactiveToggle, NoData, NotRead, Status, Unread, mono } from './parts'
import RulesTable from './RulesTable'

const Fact = ({ label, children }) => <div className="min-w-0"><dt className={`text-xs uppercase ${muted}`}>{label}</dt><dd className="mt-0.5 break-words text-sm">{children}</dd></div>
const H = ({ children }) => <h3 className="text-sm font-semibold">{children}</h3>

export default function NodeFirewall({ node }) {
  const fleet = useOutletContext()
  const q = usePolling(() => getFirewall(), [currentCluster(), node], IS_LIVE ? 60_000 : null)
  const [inactiveOnly, setInactiveOnly] = useState(false)
  const d = q.data
  if (!d) return <NoData q={q} what={`The firewall of ${node}`} />
  const time = d.at ? formatTimestamp(d.at) : null
  // what this node's firewall depends on; the guests' parts belong to the guests
  const errors = (d.errors ?? []).filter((e) => e.vmid == null && (e.node === node || e.scope === 'nodes' || e.scope === 'cluster.rules' || e.scope === 'cluster.groups'))
  const n = d.nodes?.find((x) => x.node === node)
  const nameOf = (vmid) => fleet?.data?.guests?.find((g) => g.vmid === vmid)?.name
  if (!n) return <div className="space-y-3"><Unread errors={errors} nameOf={nameOf} />{d.nodes ? <NotRead what={`The firewall of ${node}`} why="the firewall answer does not name this node" /> : <NotRead what="The nodes" why={partWhy(errors, 'nodes')} />}</div>
  const here = (r) => (r.applies ?? []).find((a) => a.node === node) ?? { active: false, why: ['unknown'] }
  const own = (r) => nodeRuleStatus(r, n, errors)
  const cluster = (r) => nodeRuleStatus(r, n, errors, here(r))
  const inactive = [...(n.rules ?? []).map(own), ...(d.cluster.rules ?? []).map(cluster)].filter(isInactive).length
  return (
    <div className="space-y-4">
      <Freshness q={q} time={time} />
      <Unread errors={errors} nameOf={nameOf} />
      <dl className="grid grid-cols-2 gap-x-5 gap-y-3 md:grid-cols-4" data-testid="fw-node-status">
        <Fact label="Really filtering"><Status wrap status={nodeStatus(n, errors, d.cluster.rules)} /></Fact>
        <Fact label="Firewall of this node">{typeof n.host_enabled !== 'boolean' ? 'Unknown' : n.host_enabled ? 'On' : 'Off'}<span className={`block text-xs ${muted}`}>It does not decide about the guests here: each has its own.</span></Fact>
        <Fact label="Backend">{n.backend ? BACKENDS[n.backend] : 'Unknown'}</Fact>
        <Fact label="Services">
          {[['pve-firewall', 'pve_firewall'], ['proxmox-firewall', 'proxmox_firewall']].map(([name, k]) => <span key={k} className="block">{name}: <span className={mono}>{n.services?.[k] ?? 'unknown'}</span></span>)}
        </Fact>
      </dl>
      <div className="space-y-2" data-testid="fw-node-options"><H>Options</H><Options options={n.options} why={partWhy(errors, 'node.options', node)} /></div>
      {inactive + (n.rules?.length ?? 0) + (d.cluster.rules?.length ?? 0) > 0 && <InactiveToggle on={inactiveOnly} onChange={setInactiveOnly} count={inactive} />}
      <div className="space-y-2" data-testid="fw-node-own"><H>Rules of this node</H>
        <RulesTable rules={n.rules} label={`Rules of ${node}`} empty="No firewall rules are configured on this node." inactiveOnly={inactiveOnly} why={partWhy(errors, 'node.rules', node)} statusOf={own} />
      </div>
      <div className="space-y-2" data-testid="fw-node-cluster"><H>Cluster rules as they apply here</H>
        <RulesTable rules={d.cluster.rules} label={`Cluster rules on ${node}`} empty="No cluster rules are configured." inactiveOnly={inactiveOnly} why={partWhy(errors, 'cluster.rules')} statusOf={cluster} />
      </div>
      {time && <p className={`text-xs ${muted}`} data-testid="fw-asof">As read from Proxmox at {time}.</p>}
    </div>
  )
}
