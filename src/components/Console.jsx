// SPDX-License-Identifier: AGPL-3.0-or-later
// The VM console (OPS-01 §1): noVNC 1.7.0 (src/vendor/novnc) in the page, through the API's websocket bridge.
//
//   POST /api/v1/vms/{node}/{vmid}/console      → { port, ticket (opaque, single use, 30 s), expires_in }
//   wss://<same origin>/api/v1/vms/{node}/{vmid}/console/ws?port=&ticket=
//
// The API opens Proxmox's vncwebsocket with the ops token and answers QEMU's VNC password challenge itself, so the
// browser never sees a Proxmox ticket or password: it is offered RFB security type None. Admins only (the API checks
// again); 30 minutes without keyboard or mouse input closes the session (close code 4000).
import { Expand, ExternalLink, Keyboard, Loader2, Maximize2, Plug, Unplug } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { cp } from '../lib/cluster'
import { guestOps } from '../lib/guestOps'
import { GatedButton } from './Gated'
import { Chip } from './NodeGuests'
import Tooltip from './Tooltip'
import { btnNeutral, btnPrimary, muted } from './ui'

export const NOVNC_VERSION = '1.7.0'

// The API's close codes (api/app/console.py): 1000 when the Proxmox side ended (the VM stopped, but also a pveproxy or
// node restart: the text does not guess which), 4000 idle, 4001 a message it does not pass on, 1008 refused. Anything else (1006: no close frame) is a lost connection.
const CLOSE_TEXT = {
  1000: 'Proxmox ended the console. Connect again.',
  4000: 'Closed after 30 minutes without keyboard or mouse input.',
  4001: 'The console was closed: the browser sent a message the server does not pass on.',
  1008: 'The console was refused (the ticket expired, or you are not allowed). Connect again.',
  1011: 'The console connection failed on the server.',
}

/**
 * UI-07: `onClose` is called when the person ends the console (Disconnect, or Pop out from the panel): the VM page
 * closes the panel, the pop-out window closes itself. A connection that ends on its own (lost, idle timeout 4000,
 * refused 1008, ticket error, VM stopped) does not call it: the console stays with its reason and Connect again.
 * Without `onClose`, Disconnect leaves the console showing "Disconnected." as before.
 * @param {{ node: string, vmid: number, name: string, running: boolean, popout?: boolean, autoConnect?: boolean,
 *   onClose?: () => void, kind?: 'vm'|'ct', cmode?: string|null }} props  LXC-01: a container's console has its own routes; `cmode` is its config's
 */
export default function Console({ node, vmid, name, running, popout = false, autoConnect = false, onClose, kind = 'vm', cmode = null }) {
  const screen = useRef(/** @type {HTMLDivElement|null} */ (null))
  const rfb = useRef(/** @type {any} */ (null))
  const [state, setState] = useState(/** @type {'idle'|'connecting'|'connected'|'closed'|'closing'} */ ('idle'))
  const [message, setMessage] = useState(/** @type {string|null} */ (null))
  const [scale, setScale] = useState(true)
  const [mode, setMode] = useState(cmode) // the ticket's answer is newer than the page's config
  const ops = guestOps(kind)
  const what = kind === 'ct' ? 'container' : 'VM'
  // UI-07 review L1: the browser refused Pop out (window.open returned no window); said inline, the panel stays.
  const [blocked, setBlocked] = useState(false)

  // UI-07: each connect (and each disconnect) is a new generation; a connect whose ticket arrives after the console
  // was disconnected or unmounted opens no WebSocket (closing the panel while "Connecting…" leaks nothing).
  const gen = useRef(0)
  // UI-07b (re-review R4): whether focus is inside this console (its screen or its controls). A connection that drops
  // moves focus to Connect again only then; someone reading elsewhere on the page (focus on <body>) is left alone.
  // Focus moving to another element: focusin follows if that element is inside. Focus moving to nothing: Chromium also
  // fires that when noVNC removes its focused screen, and focus whose element left the document still counts as inside,
  // so it is checked once the removal has finished (a microtask later). An element that is still there lost focus to
  // the page (the person clicked plain text elsewhere): outside.
  const focusInside = useRef(false)
  const onFocusIn = () => { focusInside.current = true }
  /** @param {React.FocusEvent<HTMLElement>} e */
  const onFocusOut = (e) => {
    if (!document.hasFocus()) return  // UI-07b review F1: the window lost focus, not the console; keep the flag
    if (e.relatedTarget) { focusInside.current = false; return }
    const from = /** @type {Node} */ (e.target)
    queueMicrotask(() => { if (from.isConnected) focusInside.current = false })
  }
  const disconnect = useCallback(() => {
    gen.current += 1
    try { rfb.current?.disconnect() } catch { /* already closed */ }
    rfb.current = null
  }, [])

  const connect = useCallback(async () => {
    if (!screen.current) return
    disconnect()
    const mine = gen.current
    setState('connecting')
    setMessage(null)
    setBlocked(false)
    try {
      const [{ default: RFB }, ticket] = await Promise.all([import('../vendor/novnc/core/rfb.js'), ops.consoleTicket(node, vmid)])
      if (gen.current !== mine || !screen.current) return
      if (ticket.cmode) setMode(ticket.cmode)
      // Our own WebSocket (noVNC takes one as its channel), so the close code is ours to read: 4000 is the API's idle
      // timeout, 1008 a refused ticket.
      const ws = new WebSocket(ops.consoleUrl(node, vmid, ticket), ['binary'])
      ws.binaryType = 'arraybuffer'
      let closeCode = null
      ws.addEventListener('close', (e) => { closeCode = e.code })
      const r = new RFB(screen.current, ws, { shared: true })
      r.scaleViewport = scale
      r.resizeSession = false
      r.focusOnClick = true
      r.background = 'rgb(2, 6, 23)'
      r.addEventListener('connect', () => { setState('connected'); r.focus() })
      r.addEventListener('disconnect', () => {
        // UI-07: ended here (Disconnect, Pop out, a new Connect, unmount): that path has set the state already. noVNC
        // calls a socket that just went away "clean", so the reason comes from the close code, not from detail.clean.
        if (gen.current !== mine) return
        // UI-07 review S1: noVNC has just removed its screen, and the connected controls go with this render, so focus
        // that was on either fell to the page body; give it to Connect again (next to the reason, which the status
        // announces) instead of losing it. Focus anywhere else in the page stays where it is, and so does focus on
        // <body> that was never in the console (UI-07b, R4); preventScroll: the page never jumps to the console.
        rfb.current = null
        setState('closed')
        setMessage(CLOSE_TEXT[closeCode] ?? 'The connection to the console was lost.')
        requestAnimationFrame(() => {
          const now = document.activeElement
          if (focusInside.current && (!now || now === document.body)) /** @type {HTMLElement|null} */ (screen.current?.parentElement?.querySelector('[data-testid="console-connect"]') ?? null)?.focus({ preventScroll: true })
        })
      })
      r.addEventListener('securityfailure', (e) => setMessage(`Refused: ${e.detail?.reason ?? 'security failure'}`))
      rfb.current = r
    } catch (err) {
      if (gen.current !== mine) return
      setState('closed')
      setMessage(String(err?.message ?? err))
    }
  }, [node, vmid, scale, disconnect, ops])

  useEffect(() => () => disconnect(), [disconnect])
  useEffect(() => { if (rfb.current) rfb.current.scaleViewport = scale }, [scale])
  useEffect(() => {
    if (autoConnect && running) connect()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoConnect, running])

  const open = state === 'connected'
  const popOut = () => {
    const w = window.open(cp(`/console/${node}/${vmid}`), `console-${vmid}`, 'popup,width=1100,height=760')
    // UI-07 review L1: a pop-up blocker returns no window; then the console stays here (still connected if it was)
    // and says why, instead of closing with nothing opened.
    if (!w) { setBlocked(true); return }
    disconnect()
    setState('idle')
    onClose?.()  // UI-07: the console is in its window now; the panel would only be a blank box with Connect
  }
  const endByUser = () => {
    disconnect()
    if (onClose) {
      // UI-07 review L2: the pop-out may take a moment to close or to go to the VM page; show that at once, with no
      // connected controls over an empty screen. 'closing' hides Disconnect and Connect, so nothing can run twice (a
      // second click on the removed Disconnect reaches no handler; re-review R3).
      setState('closing')
      setMessage('Closing the console…')
      onClose()
      return
    }
    setState('closed')
    setMessage('Disconnected.')
  }
  return (
    <section aria-label={`Console of ${name}`} data-testid="console" data-state={state} className="space-y-2" onFocus={onFocusIn} onBlur={onFocusOut}>
      <div role="toolbar" aria-label="Console" className="flex flex-wrap items-center gap-2">
        {!open && state !== 'closing' && (
          <GatedButton className={btnPrimary} testid="console-connect" reason={running ? null : `the ${what} is not running`}
            tip={`Opens the ${what}'s ${kind === 'ct' ? 'console' : 'screen'} here (VNC through overvisor-api). Closes after 30 minutes without input.`}
            onClick={connect} label="Connect">
            {state === 'connecting' ? <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin motion-reduce:animate-none" /> : <Plug aria-hidden="true" className="h-4 w-4" />}
            {state === 'connecting' ? 'Connecting…' : state === 'closed' ? 'Connect again' : 'Connect'}
          </GatedButton>
        )}
        {open && (
          <>
            {kind === 'vm' && <Tooltip content="Sends Ctrl+Alt+Del to the VM">
              <button type="button" className={btnNeutral} data-testid="console-cad" onClick={() => rfb.current?.sendCtrlAltDel()}>
                <Keyboard aria-hidden="true" className="h-4 w-4" />Ctrl+Alt+Del
              </button>
            </Tooltip>}
            <Tooltip content={scale ? 'Show the screen at its own size (scroll if larger)' : 'Fit the screen into the window'}>
              <button type="button" className={btnNeutral} aria-pressed={scale} onClick={() => setScale((v) => !v)} data-testid="console-scale">
                <Expand aria-hidden="true" className="h-4 w-4" />{scale ? 'Fit' : '1:1'}
              </button>
            </Tooltip>
            <Tooltip content="Full screen (Esc leaves it)">
              <button type="button" className={btnNeutral} onClick={() => screen.current?.requestFullscreen?.()} data-testid="console-fullscreen">
                <Maximize2 aria-hidden="true" className="h-4 w-4" />Full screen
              </button>
            </Tooltip>
            <button type="button" className={btnNeutral} onClick={endByUser} data-testid="console-disconnect">
              <Unplug aria-hidden="true" className="h-4 w-4" />Disconnect
            </button>
          </>
        )}
        {!popout && state !== 'closing' && (
          <Tooltip content="Opens the console in a window of its own">
            <button type="button" className={btnNeutral} onClick={popOut} data-testid="console-popout">
              <ExternalLink aria-hidden="true" className="h-4 w-4" />Pop out
            </button>
          </Tooltip>
        )}
        <span role="status" data-testid="console-status" className={`text-sm ${muted}`}>
          {state === 'connected' ? `Connected to ${name}` : message ?? (running ? 'Not connected' : `The ${what} is not running`)}
        </span>
        {kind === 'ct' && mode === 'shell' && <Chip testid="console-cmode">root shell without sign-in</Chip>}
      </div>
      {blocked && (
        <p role="alert" data-testid="console-popout-blocked" className="text-sm text-amber-800 dark:text-amber-300">
          The browser blocked the pop-out window. Allow pop-ups for this site and try Pop out again, or use the console here.
        </p>
      )}
      <div ref={screen} data-testid="console-screen" aria-label={`Screen of ${name}`}
        className={`overflow-hidden rounded-xl bg-slate-950 ring-1 ring-slate-300 dark:ring-white/10 ${popout ? 'h-[calc(100vh-5rem)]' : 'h-[min(70vh,48rem)]'} ${open ? '' : 'flex items-center justify-center'}`}>
        {!open && <p className="px-4 text-center text-sm text-slate-400">{state === 'connecting' ? 'Connecting…' : state === 'closing' ? 'Closing the console…' : 'The console shows here once connected.'}</p>}
      </div>
      <p className={`text-xs ${muted}`}>noVNC {NOVNC_VERSION}. Your keyboard and mouse go to the {what} while the screen has focus; the session closes after 30 minutes without input.</p>
    </section>
  )
}
