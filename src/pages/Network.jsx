// SPDX-License-Identifier: AGPL-3.0-or-later
// Network (FW-01): the page that the firewall, the node networks (NET-01) and SDN (SDN-01) share. Its tabs are routes
// (/network/firewall); the first one also shows at /network.
import { NavLink, useParams } from '../lib/router'
import { WatchHead } from '../components/fw/Watch'
import FirewallTab from '../components/fw/FirewallTab'
import NetWatch from '../components/net/NetWatch'
import NodesTab from '../components/net/NodesTab'
import SdnTab from '../components/sdn/SdnTab'
import { PageError, ease, focusRing } from '../components/ui'

const TABS = [{ id: 'firewall', label: 'Firewall', view: FirewallTab }, { id: 'nodes', label: 'Nodes', view: NodesTab }, { id: 'sdn', label: 'SDN', view: SdnTab }]

export default function Network() {
  const { tab: param } = useParams()
  const tab = param ? TABS.find((t) => t.id === param) : TABS[0]
  const View = tab?.view
  return (
    <div className="space-y-4" data-testid="network-page">
      <div className="flex flex-wrap items-start gap-x-6 gap-y-2">
        <h1 className="text-2xl font-semibold">Network</h1>
        <WatchHead />
      </div>
      <NetWatch />
      <nav aria-label="Network sections" className="flex gap-1 overflow-x-auto border-b border-slate-200 dark:border-white/[0.08]" data-testid="network-tabs" data-scroll-region="x">
        {TABS.map((t) => (
          <NavLink key={t.id} to={`/network/${t.id}`} aria-current={tab === t ? 'page' : undefined}
            className={`-mb-px whitespace-nowrap border-b-2 px-3 py-1.5 text-sm font-medium ${ease} ${focusRing} ${tab === t ? 'border-cobalt text-ink dark:border-cobalt-soft dark:text-white' : 'border-transparent text-slate-600 hover:text-ink dark:text-slate-400 dark:hover:text-white'}`}>
            {t.label}
          </NavLink>
        ))}
      </nav>
      {View ? <View /> : <PageError error={`No tab "${param}" on the Network page`} />}
    </div>
  )
}
