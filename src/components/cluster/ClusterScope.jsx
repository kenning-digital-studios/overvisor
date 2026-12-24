// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: everything under /c/<cid>/ belongs to that cluster. The scope sets the cluster before its pages render (so
// every API call and in-app link carries it) and keys the layout by it: switching cluster remounts the pages, so no
// state of one cluster (the fleet, a dialog, a selection) is ever shown for another.
import { Navigate, useLocation, useParams } from 'react-router-dom'
import { CLUSTER_ID_RE, getDefaultCluster, legacyRedirect, setCurrentCluster } from '../../lib/cluster'
import { useClusters } from '../../lib/clusters'
import Layout from '../Layout'
import { Loading } from '../ui'

export default function ClusterScope() {
  const { cid } = useParams()
  if (!CLUSTER_ID_RE.test(cid ?? '')) return <Navigate to="/clusters" replace />
  setCurrentCluster(cid)
  return <Layout key={cid} cid={cid} />
}

/** The pages outside any cluster (the Clusters page): no cluster is being looked at. */
export function GlobalScope() {
  setCurrentCluster(null)
  return <Layout cid={null} />
}

/** An old URL (/guests/210, /nodes/node2, /console/node2/218 …) → the default cluster's, keeping query and hash. */
export function LegacyRedirect() {
  const loc = useLocation()
  const { data, error } = useClusters()  // says which cluster is the default, when /site did not
  if (!getDefaultCluster()) return data || error ? <Navigate to="/clusters" replace /> : <Loading />
  const to = legacyRedirect(loc.pathname) ?? `/c/${getDefaultCluster()}`
  return <Navigate to={`${to}${loc.search}${loc.hash}`} replace />
}
