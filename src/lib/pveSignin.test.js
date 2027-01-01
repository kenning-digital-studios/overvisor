// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// The sign-in in a small window: what opens it, what ends it, and the one place that knows the refusal of a change (src/data/ops.js).
import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ answer: null, fresh: null, begin: null, begun: [] }))
vi.mock('../data', () => ({
  getPveSignin: async () => api.answer,
  getFreshSignin: async () => api.fresh,
  opsFor: (cid) => ({ pveSignIn: async (back) => { api.begun.push([cid, back]); return api.begin() }, freshSignIn: async (back) => { api.begun.push(['fresh', back]); return api.begin() } }),
}))
const { createOpsClient } = await import('../data/ops')
const { getFreshSignin, createFirewallWriter, createNetworkWriter, createSdnWriter } = await import('../data/pve')
const { setCurrentCluster } = await import('./cluster')
const { ASK_MS, FRESH, MOST_MS, _resetSignin, clusterAsked, dismiss, signIn, read, signinFirst, useAfterSignin, useSigninState } = await import('./pveSignin')
const { outcomeUnknown, refusal } = await import('./fwforms')
const { onInvalidate } = await import('./invalidate')
const { renderHook, act } = await import('@testing-library/react')

const EXAMPLE = JSON.parse(readFileSync('api/tests/personpve.changes.example.json', 'utf8'))
const NO = EXAMPLE.refused_no_signin
const given = (name) => ({ data: { ...EXAMPLE[name].data, ...(EXAMPLE[name].data.signed_in ? { until: Date.now() / 1000 + 3600 } : {}) }, at: Date.now() / 1000, got: Date.now() })
const answers = ({ status, body }) => async () => new Response(JSON.stringify(body), { status })
const go = 'https://login.example/authorize?state=x'
const fakeWindow = () => ({ closed: false, opener: window, close() { this.closed = true }, location: { replace: vi.fn() } })
let hook
const state = () => hook.result.current
const pass = (ms) => act(() => vi.advanceTimersByTimeAsync(ms))

beforeEach(() => {
  vi.useFakeTimers()
  _resetSignin()
  Object.assign(api, { answer: given('not_signed_in'), begin: () => ({ go }), begun: [] })
  hook = renderHook(() => useSigninState())
})
afterEach(() => { hook.unmount(); vi.useRealTimers(); vi.restoreAllMocks() })

describe('a refused change', () => {
  const opts = (r) => ({ cluster: 'acme-lab', fetch: answers(r) })
  class Xhr { upload = {}; open() {} setRequestHeader() {} send() { this.status = NO.status; this.responseText = JSON.stringify(NO.body); this.onload() } }
  it.each([
    ['a write', () => createOpsClient(opts(NO)).power('node1', 210, { action: 'start' })],
    ['a container\'s', () => createOpsClient(opts(NO)).ct.setOptions('node1', 210, {})],
    ['a console', () => createOpsClient(opts(NO)).consoleTicket('node1', 210)],
    ['an upload', () => createOpsClient({ cluster: 'acme-lab', xhr: Xhr }).upload('node1', 'local', { file: new Blob(['x']), content: 'iso', filename: 'a.iso' })],
    ['the firewall', () => createFirewallWriter(opts(NO)).change('node1', 210, 'options', {}, {})],
    ['a network', () => createNetworkWriter(opts(NO)).apply('node1', {})],
    ['SDN', () => createSdnWriter(opts(NO)).apply({})],
  ])('%s asks for the sign-in, and still fails where it was made', async (_name, send) => {
    let error
    await act(async () => { error = await send().catch((e) => e) })
    expect(error).toMatchObject({ status: 409, code: 'pve_signin', message: NO.body.detail })
    expect(state().asked).toMatchObject({ cid: 'acme-lab' })
  })
  it('a refusal by Proxmox, or another conflict, asks nothing', async () => {
    const e = await createOpsClient(opts(EXAMPLE.refused_by_proxmox)).power('node1', 210, { action: 'start' }).catch((x) => x)
    expect(e.message).toBe(EXAMPLE.refused_by_proxmox.body.detail)
    await createOpsClient(opts({ status: 409, body: { error: 'conflict', detail: 'x' } })).power('node1', 210, { action: 'start' }).catch(() => {})
    expect(state().asked).toBeNull()
  })
  it('is about the cluster that the sentence names, when this person sees it', () => {
    const of = (name) => clusterAsked({ cid: 'acme-lab', body: { detail: `Sign in to Proxmox on ${name} first` } }, [{ id: 'acme-lab', name: 'Acme' }, { id: 'lab2', name: 'Second lab' }])
    expect([of('lab2'), of('Second lab'), of('Acme'), of('elsewhere')]).toEqual(['lab2', 'lab2', 'acme-lab', 'acme-lab'])
    expect(clusterAsked({ cid: 'acme-lab', body: null }, [])).toBe('acme-lab')
  })
})

describe('before an upload', () => {
  const ask = async () => {
    let said
    await act(async () => { said = await signinFirst('acme-lab').then(() => 'send', (e) => e) })
    return said
  }
  it('asks the state, and the question comes instead of the upload', async () => {
    expect(await ask()).toMatchObject({ status: 409, code: 'pve_signin' })
    expect(state().asked).toMatchObject({ cid: 'acme-lab' })
  })
  it('signed in, or not known: it is sent', async () => {
    api.answer = given('signed_in')
    expect(await ask()).toBe('send')
    api.answer = null // an API from before
    expect(await ask()).toBe('send')
    expect(state().asked).toBeNull()
  })
  it('a cluster without the setting is not asked again', async () => {
    api.answer = { data: { mode: 'off' }, at: 1, got: Date.now() }
    await ask()
    api.answer = given('not_signed_in') // would be seen if it were read
    await ask()
    expect(state().asked).toBeNull()
    expect(state().answers['acme-lab'].data.mode).toBe('off')
  })
})

describe('the small window', () => {
  const start = async () => { const w = fakeWindow(); vi.spyOn(window, 'open').mockReturnValue(w); await act(() => signIn('acme-lab')); return w }
  it('opens in the click itself, without a way back to this page, and goes to the provider', async () => {
    const w = fakeWindow()
    const open = vi.spyOn(window, 'open').mockReturnValue(w)
    let done
    act(() => { done = signIn('acme-lab') })
    expect(open).toHaveBeenCalledTimes(1) // before anything was awaited
    await act(() => done)
    expect(w.opener).toBeNull()
    expect(w.location.replace).toHaveBeenCalledWith(go)
    expect(api.begun).toEqual([['acme-lab', '/c/acme-lab/signed-in']])
    expect(state().flow).toMatchObject({ cid: 'acme-lab', phase: 'open' })
  })
  it('blocked: says so and begins nothing', async () => {
    vi.spyOn(window, 'open').mockReturnValue(null)
    await act(() => signIn('acme-lab'))
    expect(state().flow.phase).toBe('blocked')
    expect(api.begun).toEqual([])
  })
  it.each(['http://login.example/', 'javascript:alert(1)', 'https://a:b@login.example/', undefined])('never goes to %s', async (bad) => {
    api.begin = () => ({ go: bad })
    const w = await start()
    expect(w.location.replace).not.toHaveBeenCalled()
    expect(w.closed).toBe(true)
    expect(state().flow.phase).toBe('failed')
  })
  it('signed in: the question goes, the window is closed, nothing is asked any more', async () => {
    await createOpsClient({ cluster: 'acme-lab', fetch: answers(NO) }).power('node1', 210, { action: 'start' }).catch(() => {})
    await pass(0)
    expect(state().asked).not.toBeNull()
    const w = await start()
    api.answer = given('signed_in')
    await pass(ASK_MS)
    expect(state()).toMatchObject({ asked: null, flow: null, changed: 1 })
    expect(w.closed).toBe(true)
    expect(vi.getTimerCount()).toBe(0)
  })
  it('back from the provider: never closed from here, whatever is open in it by now', async () => {
    const w = await start()
    w.location.origin = window.location.origin
    await pass(ASK_MS)
    const b = await start() // a second press leaves it, too
    b.location.origin = window.location.origin
    api.answer = given('signed_in')
    await pass(ASK_MS)
    expect(state().flow).toBeNull()
    expect([w.closed, b.closed]).toEqual([false, false])
  })
  it('closed without a sign-in: says so, and a sign-in that still ends is found', async () => {
    const w = await start()
    w.closed = true
    await pass(ASK_MS)
    expect(state().flow.phase).toBe('ended')
    api.answer = given('signed_in')
    await pass(ASK_MS)
    expect(state().flow).toBeNull()
  })
  it('stops asking when the sign-in cannot end any more', async () => {
    await start()
    await pass(MOST_MS + 2 * ASK_MS)
    expect(state().flow.phase).toBe('ended')
    expect(vi.getTimerCount()).toBe(0)
  })
  it('a second press opens another window in place of the first', async () => {
    const a = await start()
    const b = await start()
    expect([a.closed, b.closed]).toEqual([true, false])
  })
  it('Cancel closes only the question', async () => {
    await createOpsClient({ cluster: 'acme-lab', fetch: answers(NO) }).power('node1', 210, { action: 'start' }).catch(() => {})
    await start()
    act(() => dismiss())
    expect(state()).toMatchObject({ asked: null, flow: { phase: 'open' } })
  })
})

describe('after a sign-in', () => {
  const step = async (name) => { api.answer = given(name); await act(() => read('acme-lab')) }
  it('the lists are read again, also after a sign-out; what the page finds at first changes nothing', async () => {
    const again = vi.fn()
    const off = onInvalidate(again)
    await step('signed_in')
    expect(again).toHaveBeenCalledTimes(0)
    await step('not_signed_in')
    expect(again).toHaveBeenCalledTimes(1)
    await step('signed_in')
    await step('signed_in')
    expect(again).toHaveBeenCalledTimes(2)
    off()
  })
  it('only what was refused for want of it runs again', async () => {
    const refused = vi.fn(), other = vi.fn()
    await step('not_signed_in')
    const a = renderHook(() => useAfterSignin({ body: NO.body }, refused))
    const b = renderHook(() => useAfterSignin(new Error('x'), other))
    expect(refused).not.toHaveBeenCalled()
    await step('signed_in')
    expect(refused).toHaveBeenCalledTimes(1)
    expect(other).not.toHaveBeenCalled()
    a.unmount(); b.unmount()
  })
})

describe('the fresh sign-in to Overvisor', () => {
  const FRESH_EXAMPLE = JSON.parse(readFileSync('api/tests/freshsignin.example.json', 'utf8'))
  const AGAIN = FRESH_EXAMPLE.change_refused.sign_in_again
  const reply = (body) => getFreshSignin({ fetch: async () => new Response(JSON.stringify(body), { headers: { date: new Date().toUTCString() } }) })
  const now = async (name) => reply({ ...FRESH_EXAMPLE.get[name], ...(name === 'good' ? { until: Math.floor(Date.now() / 1000) + 600 } : {}) })
  const change = (r) => act(() => createOpsClient({ cluster: 'acme-lab', fetch: answers(r) }).deleteSnapshot('node1', 210, 'before').catch((e) => e))
  const start = async () => { const w = fakeWindow(); vi.spyOn(window, 'open').mockReturnValue(w); await act(() => signIn(FRESH)); return w }
  beforeEach(async () => { setCurrentCluster('acme-lab'); api.fresh = await now('not_signed_in_again') })
  afterEach(() => setCurrentCluster(null))

  it('is sent to the one address that belongs to no cluster', async () => {
    const sent = []
    await createOpsClient({ cluster: 'acme-lab', fetch: async (url, o) => { sent.push([url, o.method, o.headers['X-Overvisor-Intent'], o.body]); return new Response(JSON.stringify(FRESH_EXAMPLE.post.begun.body)) } }).freshSignIn('/c/acme-lab')
    expect(sent).toEqual([['/api/v1/fresh-signin', 'POST', '1', '{"back":"/c/acme-lab"}']])
  })
  it('the question comes, the window ends it, and no list is read again', async () => {
    const lists = vi.fn(), off = onInvalidate(lists), again = vi.fn()
    const error = await change(AGAIN)
    expect(error).toMatchObject({ status: 409, code: 'fresh_signin', message: AGAIN.body.detail })
    const refused = renderHook(() => useAfterSignin(error, again))
    expect(state().asked).toMatchObject({ cid: FRESH })
    const w = await start()
    expect(api.begun).toEqual([['fresh', '/c/acme-lab/signed-in/fresh']])
    expect(w.location.replace).toHaveBeenCalledWith(go)
    api.fresh = await now('good')
    await pass(ASK_MS)
    expect(state()).toMatchObject({ asked: null, flow: null })
    expect([w.closed, lists.mock.calls.length, again.mock.calls.length]).toEqual([true, 0, 1])
    refused.unmount()
    off()
  })
  it('then the sign-in to Proxmox, for the same change', async () => {
    await change(AGAIN)
    await start()
    api.fresh = await now('good')
    await pass(ASK_MS)
    await change(NO)
    expect(state().asked).toMatchObject({ cid: 'acme-lab' })
    vi.spyOn(window, 'open').mockReturnValue(fakeWindow())
    await act(() => signIn('acme-lab'))
    expect(api.begun.at(-1)).toEqual(['acme-lab', '/c/acme-lab/signed-in'])
    api.answer = given('signed_in')
    await pass(ASK_MS)
    expect(state()).toMatchObject({ asked: null, flow: null })
  })
  it('is over after its ten minutes: the next refusal asks again', async () => {
    api.fresh = await now('good')
    await act(() => read(FRESH))
    await pass(601_000)
    api.fresh = await now('not_signed_in_again')
    await change(AGAIN)
    expect(state().asked).toMatchObject({ cid: FRESH })
  })
  it('a mistake in the settings asks for no sign-in, and is no unknown end of a change', async () => {
    const { unusable } = FRESH_EXAMPLE.change_refused
    const error = await change(unusable)
    expect(error.message).toBe(unusable.body.detail)
    expect(state().asked).toBeNull()
    expect([outcomeUnknown(error), refusal(error).why]).toEqual([false, `${unusable.body.detail}.`])
  })
  it.each([{}, { mode: 'fresh' }, { mode: 'fresh', until: 'x' }])('an answer it does not understand is none: %j', async (body) => {
    await expect(reply(body)).rejects.toMatchObject({ kind: 'invalid' })
  })
})
