// SPDX-License-Identifier: AGPL-3.0-or-later
// The console in a window of its own (OPS-01 §1): /console/:node/:vmid, no header or navigation, connects at once.
import { useEffect } from 'react'
import { Link, useNavigate, useParams } from '../lib/router'
import { getSite } from '../lib/site'
import Console from '../components/Console'
import { Loading, PageError, muted } from '../components/ui'
import { getVm } from '../data'
import { useAsync } from '../lib/useAsync'

/**
 * UI-07: Disconnect closes the window. A browser closes only a window a script opened (Pop out); a typed or bookmarked
 * URL is refused (window.closed stays false), and then the page goes to the VM's page in the same cluster instead
 * (navigate scopes the path to the current cluster), so the person is never left on a blank console.
 * @param {(to: string, opts?: any) => void} navigate
 * @param {number} vmid
 * @param {Window} [win]
 */
export function closeConsoleWindow(navigate, vmid, win = window) {
  try { win.close() } catch { /* refused */ }
  if (win.closed) return
  // Some browsers close a moment later; give it a beat before falling back.
  setTimeout(() => { if (!win.closed) navigate(`/guests/${vmid}`, { replace: true }) }, 150)
}

export default function ConsolePage() {
  const navigate = useNavigate()
  const { node, vmid: raw } = useParams()
  const vmid = Number(raw)
  const vm = useAsync(() => getVm(node, vmid), [node, vmid])
  const name = vm.data?.config?.name ?? `VM ${vmid}`
  useEffect(() => { document.title = `${name} · console · ${getSite().name}` }, [name])
  if (vm.error) return <main className="p-4"><PageError error={vm.error} /></main>
  if (vm.loading && !vm.data) return <main className="p-4"><Loading /></main>
  if (!vm.data) return <main className="p-4">No VM {raw} on {node}. <Link className="underline" to="/guests">Guests</Link></main>
  return (
    <main className="space-y-2 p-3" data-testid="console-page">
      <h1 className="text-base font-semibold">{name} <span className={`font-normal ${muted}`}>VM {vmid} on {node}</span></h1>
      <Console node={node} vmid={vmid} name={name} running={vm.data.status?.status === 'running'} popout autoConnect
        onClose={() => closeConsoleWindow(navigate, vmid)} />
    </main>
  )
}
