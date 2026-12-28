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
// later, the app is rendered again with it (a new key: everything reads the policy afresh). That throws away what is open and typed, so
// it waits while a dialog is open or the field that somebody typed in is still on the page.
const SITE_WAIT_MS = 2000
const LOOK_AGAIN_MS = 500
const root = ReactDOM.createRoot(document.getElementById('root'))
let round = 0
const render = () => root.render(<React.StrictMode><App key={round} /></React.StrictMode>)

/** @type {EventTarget|null} the last field that somebody typed in */
let typed = null
document.addEventListener('input', (e) => { typed = e.target }, true)
const again = () => {
  if (document.querySelector('dialog[open]') || (typed instanceof Node && typed.isConnected)) { setTimeout(again, LOOK_AGAIN_MS); return }
  round += 1
  render()
}

const loaded = getSiteInfo().catch(() => null).then((s) => {
  if (!s) return
  setSite(s)
  if (s.default_cluster) setDefaultCluster(s.default_cluster)
  document.title = getSite().name
  if (round) again()
})
Promise.race([loaded, new Promise((r) => { setTimeout(r, SITE_WAIT_MS) })]).then(() => { round = 1; render() })
