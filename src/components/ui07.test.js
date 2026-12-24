// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-07: the console's callbacks. Disconnect by the person calls onClose (the VM page
// closes the panel, the pop-out closes its window); Pop out calls it after opening the window; a connection that ends
// on its own (lost, idle 4000, refused 1008, ticket error) does not, and the console keeps its reason and Connect
// again. Unmounting disconnects, and a connect still waiting for its ticket opens no WebSocket afterwards.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const rfbs = []
const sockets = []
let ticket = () => Promise.resolve({ port: 5900, ticket: 't' })

vi.mock('../lib/session', async (orig) => ({
  ...(await orig()),
  useMe: () => ({ me: { user: 'a', roles: ['admin'], writes: true } }),
}))
vi.mock('../data', async (orig) => ({
  ...(await orig()),
  ops: { consoleTicket: () => ticket(), consoleUrl: () => 'ws://127.0.0.1/api/v1/clusters/site-b/vms/node2/100/console/ws?port=5900&ticket=t' },
}))
vi.mock('../vendor/novnc/core/rfb.js', () => ({
  default: class FakeRFB extends EventTarget {
    constructor(el, ws) { super(); this.ws = ws; this.disconnects = 0; rfbs.push(this) }
    disconnect() { this.disconnects += 1; queueMicrotask(() => this.dispatchEvent(Object.assign(new Event('disconnect'), { detail: { clean: true } }))) }
    focus() {}
    sendCtrlAltDel() {}
  },
}))

class FakeWS extends EventTarget {
  constructor(url) { super(); this.url = url; sockets.push(this) }
  close() {}
}

const { default: Console } = await import('./Console')
const { closeConsoleWindow } = await import('../pages/ConsolePage')
const { setCurrentCluster } = await import('../lib/cluster')
const { scoped } = await import('../lib/router')

const base = { node: 'node2', vmid: 100, name: 'app1', running: true, autoConnect: true }
const flush = () => act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve() })
async function connected(props) {
  const r = render(h(Console, { ...base, ...props }))
  await flush()
  const rfb = rfbs.at(-1)
  await act(async () => { rfb.dispatchEvent(new Event('connect')) })
  expect(screen.getByTestId('console').dataset.state).toBe('connected')
  return { ...r, rfb }
}
/** The connection ends on its own: the socket's close code first, then noVNC's disconnect event. */
async function dropped(rfb, code, clean = false) {
  await act(async () => {
    rfb.ws.dispatchEvent(Object.assign(new Event('close'), { code }))
    rfb.dispatchEvent(Object.assign(new Event('disconnect'), { detail: { clean } }))
  })
}

beforeEach(() => {
  rfbs.length = 0
  sockets.length = 0
  ticket = () => Promise.resolve({ port: 5900, ticket: 't' })
  vi.stubGlobal('WebSocket', FakeWS)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

describe('Disconnect by the person', () => {
  it('calls onClose once and disconnects noVNC', async () => {
    const onClose = vi.fn()
    const { rfb } = await connected({ onClose })
    fireEvent.click(screen.getByTestId('console-disconnect'))
    expect(onClose).toHaveBeenCalledTimes(1)
    expect(rfb.disconnects).toBe(1)
  })
  it('without onClose, the console stays and says Disconnected. (as before)', async () => {
    const { rfb } = await connected({})
    fireEvent.click(screen.getByTestId('console-disconnect'))
    await flush()
    expect(rfb.disconnects).toBe(1)
    expect(screen.getByTestId('console').dataset.state).toBe('closed')
    expect(screen.getByTestId('console-status').textContent).toBe('Disconnected.')
    expect(screen.getByTestId('console-connect').textContent).toContain('Connect again')
  })
})

describe('Pop out', () => {
  it('opens the window for this VM and then calls onClose', async () => {
    const open = vi.fn(() => /** @type {any} */ ({}))  // a window, as when no pop-up blocker refuses it
    vi.stubGlobal('open', open)
    const onClose = vi.fn()
    const { rfb } = await connected({ onClose })
    fireEvent.click(screen.getByTestId('console-popout'))
    expect(open).toHaveBeenCalledWith(expect.stringMatching(/\/console\/node2\/100$/), 'console-100', expect.any(String))
    expect(onClose).toHaveBeenCalledTimes(1)
    expect(rfb.disconnects).toBe(1)
    expect(open.mock.invocationCallOrder[0]).toBeLessThan(onClose.mock.invocationCallOrder[0])
  })
})

describe('not ended by the person: onClose is not called, the reason and Connect again stay', () => {
  const cases = [
    ['connection lost', 1006, false, 'The connection to the console was lost.'],
    ['idle timeout 4000', 4000, true, 'Closed after 30 minutes without keyboard or mouse input.'],
    ['refused 1008', 1008, false, 'The console was refused (the ticket expired, or you are not allowed). Connect again.'],
    ['server failure 1011', 1011, false, 'The console connection failed on the server.'],
    ['network cut: noVNC says clean, the socket had no close frame', 1006, true, 'The connection to the console was lost.'],
    ['VM stopped: Proxmox side ended, 1000', 1000, true, 'Proxmox ended the console. Connect again.'],
    ['unknown RFB message 4001', 4001, true, 'The console was closed: the browser sent a message the server does not pass on.'],
  ]
  for (const [what, code, clean, text] of cases) {
    it(what, async () => {
      const onClose = vi.fn()
      const { rfb } = await connected({ onClose })
      await dropped(rfb, code, clean)
      expect(onClose).not.toHaveBeenCalled()
      expect(screen.getByTestId('console').dataset.state).toBe('closed')
      expect(screen.getByTestId('console-status').textContent).toBe(text)
      expect(screen.getByTestId('console-connect').textContent).toContain('Connect again')
    })
  }
  it('ticket error', async () => {
    ticket = () => Promise.reject(new Error('The VM is not running'))
    const onClose = vi.fn()
    render(h(Console, { ...base, onClose }))
    await flush()
    expect(onClose).not.toHaveBeenCalled()
    expect(sockets).toHaveLength(0)
    expect(screen.getByTestId('console-status').textContent).toBe('The VM is not running')
    expect(screen.getByTestId('console-connect').textContent).toContain('Connect again')
  })
  it('VM stopped: Connect again says why it is unavailable', async () => {
    const onClose = vi.fn()
    const { rfb, rerender } = await connected({ onClose })
    await dropped(rfb, 1006)
    rerender(h(Console, { ...base, running: false, onClose }))
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByTestId('console-connect').getAttribute('aria-disabled')).toBe('true')
  })
})

describe('a new Connect', () => {
  it("the old session's late disconnect event does not overwrite the new one", async () => {
    const { rfb } = await connected({})
    await dropped(rfb, 1006)
    fireEvent.click(screen.getByTestId('console-connect'))
    await flush()
    const next = rfbs.at(-1)
    await act(async () => { next.dispatchEvent(new Event('connect')) })
    await act(async () => { rfb.dispatchEvent(Object.assign(new Event('disconnect'), { detail: { clean: true } })) })
    expect(screen.getByTestId('console').dataset.state).toBe('connected')
  })
})

describe('unmount', () => {
  it('disconnects a connected console (closing the panel by the Console button)', async () => {
    const onClose = vi.fn()
    const { rfb, unmount } = await connected({ onClose })
    unmount()
    expect(rfb.disconnects).toBe(1)
    expect(onClose).not.toHaveBeenCalled()
  })
  it('while the ticket is still on its way: no WebSocket is opened afterwards', async () => {
    let resolve
    ticket = () => new Promise((r) => { resolve = r })
    const { unmount } = render(h(Console, { ...base }))
    await flush()
    unmount()
    resolve({ port: 5900, ticket: 't' })
    await flush()
    expect(sockets).toHaveLength(0)
    expect(rfbs).toHaveLength(0)
  })
})

describe('every cluster (site-b as well as acme-lab)', () => {
  afterEach(() => setCurrentCluster(null))
  it('Pop out opens the console under the current cluster', async () => {
    setCurrentCluster('site-b')
    const open = vi.fn(() => /** @type {any} */ ({}))  // a window, as when no pop-up blocker refuses it
    vi.stubGlobal('open', open)
    await connected({ onClose: vi.fn() })
    fireEvent.click(screen.getByTestId('console-popout'))
    expect(open.mock.calls[0][0]).toBe('/c/site-b/console/node2/100')
  })
  it("the pop-out's fallback goes to the VM page of the same cluster (the router scopes /guests/<vmid>)", () => {
    setCurrentCluster('site-b')
    vi.useFakeTimers()
    const to = []
    closeConsoleWindow((path) => to.push(scoped(path)), 100, /** @type {any} */ ({ closed: false, close() {} }))
    vi.advanceTimersByTime(1000)
    expect(to).toEqual(['/c/site-b/guests/100'])
  })
})

describe('closeConsoleWindow (the pop-out page)', () => {
  it('a window the browser closes: no navigation', () => {
    vi.useFakeTimers()
    const win = { closed: false, close() { this.closed = true } }
    const navigate = vi.fn()
    closeConsoleWindow(navigate, 100, /** @type {any} */ (win))
    vi.advanceTimersByTime(1000)
    expect(navigate).not.toHaveBeenCalled()
  })
  it('a window the browser refuses to close (opened by URL): goes to the VM page, replacing the console', () => {
    vi.useFakeTimers()
    const win = { closed: false, close() {} }
    const navigate = vi.fn()
    closeConsoleWindow(navigate, 100, /** @type {any} */ (win))
    vi.advanceTimersByTime(1000)
    expect(navigate).toHaveBeenCalledWith('/guests/100', { replace: true })
  })
  it('close() that throws counts as refused', () => {
    vi.useFakeTimers()
    const win = { closed: false, close() { throw new Error('no') } }
    const navigate = vi.fn()
    closeConsoleWindow(navigate, 100, /** @type {any} */ (win))
    vi.advanceTimersByTime(1000)
    expect(navigate).toHaveBeenCalledTimes(1)
  })
})
