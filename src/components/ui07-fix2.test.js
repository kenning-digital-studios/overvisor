// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-07 re-review fixes (R3): the blocked-pop-out alert is cleared by a new Connect
// (the one place that clears it; a Pop out that opens unmounts the panel anyway), and focus on a connected control that
// goes away with the connection moves to Connect again.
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

describe('R3: focus after a lost connection', () => {
  it('focus on a connected control (Ctrl+Alt+Del), removed with the connection, goes to Connect again', async () => {
    const { rfb } = await connected({ onClose: vi.fn() })
    screen.getByTestId('console-cad').focus()
    await act(async () => {
      rfb.ws.dispatchEvent(Object.assign(new Event('close'), { code: 1006 }))
      rfb.dispatchEvent(new Event('disconnect'))
    })
    await act(async () => { await new Promise((r) => requestAnimationFrame(r)) })
    expect(screen.queryByTestId('console-cad')).toBeNull()
    expect(document.activeElement).toBe(screen.getByTestId('console-connect'))
  })
})

describe('R3: the blocked-pop-out alert', () => {
  it('stays while the console is connected, and Connect again (after the connection was lost) clears it', async () => {
    vi.stubGlobal('open', vi.fn(() => null))
    const { rfb } = await connected({ onClose: vi.fn() })
    fireEvent.click(screen.getByTestId('console-popout'))
    expect(screen.getByTestId('console-popout-blocked')).toBeTruthy()
    await act(async () => { rfb.dispatchEvent(new Event('disconnect')) })
    expect(screen.getByTestId('console').dataset.state).toBe('closed')
    expect(screen.getByTestId('console-popout-blocked')).toBeTruthy()  // a lost connection does not clear it
    fireEvent.click(screen.getByTestId('console-connect'))
    expect(screen.queryByTestId('console-popout-blocked')).toBeNull()
    await flush()
    expect(rfbs).toHaveLength(2)
  })
})
