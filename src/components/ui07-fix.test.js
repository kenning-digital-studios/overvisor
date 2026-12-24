// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-07 review fixes: L1 a blocked Pop out keeps the panel and says so; L2 Disconnect
// in a window that closes itself shows "Closing the console…" at once and a second click does nothing; S1 focus that
// noVNC's removed screen drops goes to Connect again; L3 the 1000 text does not guess the cause.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const rfbs = []
vi.mock('../lib/session', async (orig) => ({ ...(await orig()), useMe: () => ({ me: { user: 'a', roles: ['admin'], writes: true } }) }))
vi.mock('../data', async (orig) => ({
  ...(await orig()),
  ops: { consoleTicket: () => Promise.resolve({ port: 5900, ticket: 't' }), consoleUrl: () => 'ws://127.0.0.1/x' },
}))
vi.mock('../vendor/novnc/core/rfb.js', () => ({
  default: class FakeRFB extends EventTarget {
    constructor(el, ws) {
      super(); this.ws = ws; this.el = el; this.disconnects = 0; rfbs.push(this)
      // noVNC puts a focusable screen into the target and removes it on disconnect
      this.screen = document.createElement('div'); this.screen.tabIndex = 0; el.appendChild(this.screen)
    }
    disconnect() { this.disconnects += 1 }
    focus() { this.screen.focus() }
  },
}))
class FakeWS extends EventTarget { close() {} }

const { default: Console } = await import('./Console')
const base = { node: 'node4', vmid: 214, name: 'crm1', running: true, autoConnect: true }
const flush = () => act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve() })
async function connected(props) {
  const r = render(h(Console, { ...base, ...props }))
  await flush()
  const rfb = rfbs.at(-1)
  await act(async () => { rfb.dispatchEvent(new Event('connect')) })
  expect(screen.getByTestId('console').dataset.state).toBe('connected')
  return { ...r, rfb }
}

beforeEach(() => { rfbs.length = 0; vi.stubGlobal('WebSocket', FakeWS) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('L1: Pop out blocked by the browser', () => {
  it('keeps the panel connected and says the browser blocked the pop-out window', async () => {
    vi.stubGlobal('open', vi.fn(() => null))
    const onClose = vi.fn()
    const { rfb } = await connected({ onClose })
    fireEvent.click(screen.getByTestId('console-popout'))
    expect(onClose).not.toHaveBeenCalled()
    expect(rfb.disconnects).toBe(0)
    expect(screen.getByTestId('console').dataset.state).toBe('connected')
    expect(screen.getByRole('alert').textContent).toMatch(/^The browser blocked the pop-out window\./)
  })
  it('a Pop out that opens afterwards closes the panel', async () => {
    const open = vi.fn(() => null)
    vi.stubGlobal('open', open)
    const onClose = vi.fn()
    await connected({ onClose })
    fireEvent.click(screen.getByTestId('console-popout'))
    open.mockImplementation(() => ({}))
    fireEvent.click(screen.getByTestId('console-popout'))
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})

describe('L2: Disconnect in a window that closes itself (or goes to the VM page)', () => {
  it('shows the closing state at once, without the connected controls, and a second click does nothing', async () => {
    const onClose = vi.fn()
    const { rfb } = await connected({ onClose, popout: true })
    const btn = screen.getByTestId('console-disconnect')
    fireEvent.click(btn)
    expect(screen.getByTestId('console').dataset.state).toBe('closing')
    expect(screen.getByTestId('console-status').textContent).toBe('Closing the console…')
    expect(screen.queryByTestId('console-disconnect')).toBeNull()
    expect(screen.queryByTestId('console-cad')).toBeNull()
    expect(screen.queryByTestId('console-connect')).toBeNull()
    fireEvent.click(btn)  // the element captured before the re-render
    expect(onClose).toHaveBeenCalledTimes(1)
    expect(rfb.disconnects).toBe(1)
  })
})

describe('S1: the VM stops while the console has focus', () => {
  it('focus goes to Connect again, next to the reason (L3: no guessed cause)', async () => {
    const { rfb } = await connected({ onClose: vi.fn() })
    expect(document.activeElement).toBe(rfb.screen)
    await act(async () => {
      rfb.screen.remove()  // noVNC removes its screen before the disconnect event
      rfb.ws.dispatchEvent(Object.assign(new Event('close'), { code: 1000 }))
      rfb.dispatchEvent(new Event('disconnect'))
    })
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)) })
    expect(screen.getByTestId('console-status').textContent).toBe('Proxmox ended the console. Connect again.')
    expect(document.activeElement).toBe(screen.getByTestId('console-connect'))
  })
  it('focus elsewhere in the page stays where it is', async () => {
    const other = document.createElement('button'); document.body.appendChild(other)
    const { rfb } = await connected({ onClose: vi.fn() })
    other.focus()
    await act(async () => {
      rfb.ws.dispatchEvent(Object.assign(new Event('close'), { code: 1006 }))
      rfb.dispatchEvent(new Event('disconnect'))
    })
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)) })
    expect(document.activeElement).toBe(other)
    other.remove()
  })
})
