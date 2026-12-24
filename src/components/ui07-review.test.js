// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-07: regression tests for its review.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const rfbs = []
vi.mock('../lib/session', async (orig) => ({ ...(await orig()), useMe: () => ({ me: { user: 'a', roles: ['admin'], writes: true } }) }))
vi.mock('../data', async (orig) => ({
  ...(await orig()),
  ops: { consoleTicket: () => Promise.resolve({ port: 5900, ticket: 't' }), consoleUrl: () => 'ws://127.0.0.1/x' },
}))
vi.mock('../vendor/novnc/core/rfb.js', () => ({
  default: class FakeRFB extends EventTarget {
    constructor(el, ws) { super(); this.ws = ws; rfbs.push(this) }
    disconnect() {}
    focus() {}
  },
}))
class FakeWS extends EventTarget { close() {} }

const { default: Console } = await import('./Console')
const base = { node: 'node4', vmid: 214, name: 'crm1', running: true, autoConnect: true }
const flush = () => act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve() })

beforeEach(() => { rfbs.length = 0; vi.stubGlobal('WebSocket', FakeWS) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('regression L1: Pop out blocked by the browser (window.open returns null): the inline panel stays, it does not close with nothing opened', async () => {
  // UI-07 §2 says "after opening the window, close the inline panel". popOut() calls onClose whether or not a window
  // opened, so with a pop-up blocker the console simply disappears and nothing says why.
  vi.stubGlobal('open', vi.fn(() => null))
  const onClose = vi.fn()
  render(h(Console, { ...base, onClose }))
  await flush()
  await act(async () => { rfbs.at(-1).dispatchEvent(new Event('connect')) })
  fireEvent.click(screen.getByTestId('console-popout'))
  expect(onClose).not.toHaveBeenCalled()
})
