// SPDX-License-Identifier: AGPL-3.0-or-later
import React from 'react'
import ReactDOM from 'react-dom/client'
import '@fontsource-variable/inter'
import './fonts.css'
import App from './App'
import { getSiteInfo } from './data'
import { setDefaultCluster } from './lib/cluster'
import { getSite, setSite } from './lib/site'
import './index.css'

// GEN-01: the deployment's policy (time zone, tag meanings, …) comes first, so nothing is ever shown in another zone or
// without its marks. An API that does not answer holds the first render for SITE_WAIT_MS at most; if the answer comes
// later, the app is rendered again with it (a new key: everything reads the policy afresh).
const SITE_WAIT_MS = 2000
const root = ReactDOM.createRoot(document.getElementById('root'))
let round = 0
const render = () => root.render(<React.StrictMode><App key={round} /></React.StrictMode>)

const loaded = getSiteInfo().catch(() => null).then((s) => {
  if (!s) return
  setSite(s)
  if (s.default_cluster) setDefaultCluster(s.default_cluster)
  document.title = getSite().name
  if (round) { round += 1; render() }
})
Promise.race([loaded, new Promise((r) => { setTimeout(r, SITE_WAIT_MS) })]).then(() => { round = 1; render() })
