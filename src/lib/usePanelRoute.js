// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-02: the VM page's side panel lives in the URL (?panel=cpu, ?panel=add-disk&…, ?panel=rollback&snap=…), so a
// deep link from the command palette opens it, and Back closes it. Opening pushes a history entry and remembers how
// many it pushed (location.state.panelDepth); closing goes back that many, or, for a panel opened by a deep link
// (nothing pushed), replaces the URL without the panel. Either way the page underneath stays where it was.
import { useRef } from 'react'
import { useLocation, useNavigate, useSearchParams } from './router'
import { PANEL_IDS } from './vmMenus'

const PANEL_KEYS = ['do', 'panel', 'row', 'snap']

export function usePanelRoute() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const location = useLocation()
  const raw = params.get('panel')
  const panel = raw && PANEL_IDS.includes(raw) ? raw : null

  /** Open a panel (`extra`: row, snap). From one panel to another, Back returns to the first. */
  const open = (id, extra = {}) => {
    const p = new URLSearchParams(params)
    for (const k of PANEL_KEYS) p.delete(k)
    p.set('panel', id)
    for (const [k, v] of Object.entries(extra)) if (v != null) p.set(k, v)
    navigate({ search: `?${p}` }, { state: { panelDepth: (location.state?.panelDepth ?? 0) + 1 } })
  }
  // One close per panel: two quick Esc presses (or Esc and a click) must not go back twice, past the page.
  const closing = useRef(null)
  const close = () => {
    if (!panel || closing.current === location.key) return
    closing.current = location.key
    const depth = location.state?.panelDepth ?? 0
    if (depth > 0) { navigate(-depth); return }
    setParams((p) => { for (const k of PANEL_KEYS) p.delete(k); return p }, { replace: true })
  }
  return { panel, raw, row: params.get('row'), snap: params.get('snap'), open, close, key: location.key }
}
