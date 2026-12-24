// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-07 re-review: the Connect button stays while "Connecting…", so a second
// Connect before the first ticket arrives must not open two WebSockets (the generation check after the ticket; the
// unmount case alone is also covered by the screen ref, so the existing tests do not pin the generation check).
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const rfbs = []
const sockets = []
let ticket = () => Promise.resolve({ port: 5900, ticket: 't' })

vi.mock('../lib/session', async (orig) => ({ ...(await orig()), useMe: () => ({ me: { user: 'a', roles: ['admin'], writes: true } }) }))
vi.mock('../data', async (orig) => ({
  ...(await orig()),
  ops: { consoleTicket: () => ticket(), consoleUrl: () => 'ws://127.0.0.1/api/v1/clusters/site-b/vms/node2/100/console/ws?port=5900&ticket=t' },
}))
vi.mock('../vendor/novnc/core/rfb.js', () => ({
  default: class FakeRFB extends EventTarget {
    constructor(el, ws) { super(); this.ws = ws; rfbs.push(this) }
    disconnect() {}
    focus() {}
  },
}))
class FakeWS extends EventTarget {
  constructor(url) { super(); this.url = url; sockets.push(this) }
  close() {}
}

const { default: Console } = await import('./Console')
const base = { node: 'node2', vmid: 100, name: 'app1', running: true, autoConnect: false }
const flush = () => act(async () => { for (let i = 0; i < 5; i++) await Promise.resolve() })

beforeEach(() => { rfbs.length = 0; sockets.length = 0; vi.stubGlobal('WebSocket', FakeWS) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('Connect twice while the first ticket is still on its way: one WebSocket, the first ticket opens nothing', async () => {
  const pending = []
  ticket = () => new Promise((r) => { pending.push(r) })
  render(h(Console, base))
  fireEvent.click(screen.getByTestId('console-connect'))
  await flush()
  expect(screen.getByTestId('console').dataset.state).toBe('connecting')
  fireEvent.click(screen.getByTestId('console-connect'))  // still shown while Connecting…
  await flush()
  expect(pending).toHaveLength(2)
  pending[0]({ port: 5900, ticket: 'first' })
  await flush()
  expect(sockets).toHaveLength(0)  // the first connect was superseded
  pending[1]({ port: 5900, ticket: 'second' })
  await flush()
  expect(sockets).toHaveLength(1)
  expect(rfbs).toHaveLength(1)
})
