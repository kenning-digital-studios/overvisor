// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: / is the Clusters page; with exactly one cluster it goes straight to that cluster's view.
import { Navigate } from 'react-router-dom'
import { Loading } from '../components/ui'
import { useClusters } from '../lib/clusters'
import Clusters from './Clusters'

export default function Home() {
  const { data, error, list } = useClusters()
  if (!data && !error) return <Loading />
  if (list.length === 1 && list[0].state === 'ok') return <Navigate to={`/c/${list[0].id}`} replace />
  return <Clusters />
}
