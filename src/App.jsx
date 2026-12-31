// SPDX-License-Identifier: AGPL-3.0-or-later
import { Suspense, lazy } from 'react'
import { BrowserRouter, Route, Routes, useParams } from 'react-router-dom'
import { CLUSTER_ID_RE, setCurrentCluster } from './lib/cluster'
import ClusterScope, { GlobalScope, LegacyRedirect, useInstead } from './components/cluster/ClusterScope'
import { SigninQuestion } from './components/PveSignin'
import { Loading } from './components/ui'
import Guests from './pages/Guests'
import Job from './pages/Job'
import NotFound from './pages/NotFound'

// PROV-01: the create and deploy pages load on first visit, so the main chunk stays under the 500 kB code limit
// (vite.config.js codeChunkLimit) now that VM-01's hardware forms and PROV-01's pages are in one build.
// UI-02: the VM page (its header menus, side panel and forms) loads as its own chunk, keeping the main one under 500 kB.
const Vm = lazy(() => import('./pages/Vm'))
const NewVm = lazy(() => import('./pages/NewVm'))
const NewContainer = lazy(() => import('./pages/NewContainer'))  // LXC-01
const Deploy = lazy(() => import('./pages/Deploy'))
// OPS-01: the console (noVNC), nodes, HA and activity pages load the same way.
const ConsolePage = lazy(() => import('./pages/ConsolePage'))
const Nodes = lazy(() => import('./pages/Nodes'))
const Node = lazy(() => import('./pages/Node'))
const Ha = lazy(() => import('./pages/Ha'))
const Activity = lazy(() => import('./pages/Activity'))
const Storage = lazy(() => import('./pages/Storage'))  // with OPS-01's upload, download and delete dialogs
const Backups = lazy(() => import('./pages/Backups'))  // BKP-01
const Network = lazy(() => import('./pages/Network'))  // FW-01
// CLU-01: the Clusters page and one cluster's view.
const Home = lazy(() => import('./pages/Home'))
const Clusters = lazy(() => import('./pages/Clusters'))
const ClusterView = lazy(() => import('./pages/ClusterView'))
const SignedIn = lazy(() => import('./pages/SignedIn'))
const OLD = ['guests', 'storage', 'backups', 'nodes', 'ha', 'activity', 'new', 'deploy', 'jobs', 'console']
const later = (el) => <Suspense fallback={<Loading />}>{el}</Suspense>

/** A window of its own of one cluster (no layout around it): a VM's console, or the end of a sign-in to Proxmox. */
function WindowScope({ page: Page }) {
  const { cid } = useParams()
  const instead = useInstead(cid)
  if (!CLUSTER_ID_RE.test(cid ?? '')) return <NotFound />
  setCurrentCluster(instead ? null : cid)
  if (instead) return <main className="p-4">{instead}</main>
  return <>{later(<Page key={cid} cid={cid} />)}<SigninQuestion /></>
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* CLU-01: one cluster's pages live under /c/<cid>/; the old URLs go to the default cluster's. */}
        <Route path="c/:cid/console/:node/:vmid" element={<WindowScope page={ConsolePage} />} />
        <Route path="c/:cid/signed-in" element={<WindowScope page={SignedIn} />} />
        <Route path="c/:cid" element={<ClusterScope />}>
          <Route index element={later(<ClusterView />)} />
          <Route path="guests" element={<Guests />} />
          <Route path="guests/:vmid" element={later(<Vm />)} />
          <Route path="guests/:vmid/:tab" element={later(<Vm />)} />
          <Route path="storage" element={later(<Storage />)} />
          <Route path="network/:tab?" element={later(<Network />)} />
          <Route path="backups" element={later(<Backups />)} />
          <Route path="nodes" element={later(<Nodes />)} />
          <Route path="nodes/:node" element={later(<Node />)} />
          <Route path="ha" element={later(<Ha />)} />
          <Route path="activity" element={later(<Activity />)} />
          <Route path="new/vm" element={later(<NewVm mode="vm" />)} />
          <Route path="new/container" element={later(<NewContainer />)} />
          <Route path="new/template" element={later(<NewVm mode="template" />)} />
          <Route path="deploy" element={later(<Deploy />)} />
          <Route path="jobs/:id" element={<Job />} />
          <Route path="*" element={<NotFound />} />
        </Route>
        {OLD.map((p) => <Route key={p} path={`${p}/*`} element={<LegacyRedirect />} />)}
        <Route element={<GlobalScope />}>
          <Route index element={later(<Home />)} />
          <Route path="clusters" element={later(<Clusters />)} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
