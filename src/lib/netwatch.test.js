// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: what the bar says after an apply, in every state and when Overvisor itself does not answer any more.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { blocks, netWatcher, stopped, toWatch, viewOf } from './netwatch'

const T = Date.UTC(2026, 9, 5, 14, 2, 11) / 1000
const RECOVERY = [{ text: 'Load it.', command: 'ifreload -a', lines: null }]
const W = (state, more = {}) => toWatch({ node: 'node3', state, started: T - 60, since: T, by: 'admin@acme.example', detail: null, recovery: RECOVERY, ...more })
const seen = (watch, more = {}) => viewOf({ watch, at: T + 5, failures: 0, error: null, pending: null, ...more })
const LOST = { failures: 2, error: new Error('x') }

describe('what is said', () => {
  it('nothing without a watch', () => { expect(seen(null)).toBeNull(); expect(toWatch(null)).toBeNull(); expect(blocks({ watch: null, pending: null })).toBeNull() })
  it('running: no colour of a state, and the steps are there', () => {
    const v = seen(W('running'))
    expect(v).toMatchObject({ node: 'node3', urgent: false, closable: false, steps: RECOVERY, status: { tone: 'unknown', label: 'Applying: node3' } })
    expect(v.status.why[0]).toBe('Since 14:01:11 UTC, by admin@acme.example.')
  })
  it('no answer: red, since when, with the steps in sight, and nobody can close it', () => {
    const v = seen(W('no_answer', { detail: 'No route to host' }))
    expect(v).toMatchObject({ urgent: true, closable: false, steps: RECOVERY, status: { tone: 'bad', label: 'No answer: node3', why: ['node3 has not answered since the apply at 14:01:11 UTC.', 'No route to host'] } })
    expect(seen(W('no_answer'), { closed: W('no_answer').id })).not.toBeNull()
  })
  it('applied is green and goes after two minutes, or when it is closed; failed stays until it is closed', () => {
    expect(seen(W('applied'))).toMatchObject({ closable: true, status: { tone: 'good', label: 'Applied: node3' } })
    expect(seen(W('applied'), { at: T + 121 })).toBeNull()
    expect(seen(W('applied'), { closed: W('applied').id })).toBeNull()
    expect(seen(W('failed', { detail: 'error: vmbr2' }), { at: T + 9999 })).toMatchObject({ urgent: true, closable: true, status: { tone: 'bad', label: 'Failed: node3' } })
  })
  it('applied and failed say what the API says: failed is not always an error of the task', () => {
    expect(seen(W('applied', { detail: 'node3 answers, and nothing is staged any more.' })).status.why).toEqual(['node3 answers, and nothing is staged any more.', 'Seen 14:02:11 UTC.'])
    const why = seen(W('failed', { detail: 'node3 is not in the cluster any more, so Overvisor does not ask on.' })).status.why
    expect(why).toEqual(['node3 is not in the cluster any more, so Overvisor does not ask on.', 'Since 14:02:11 UTC.'])
  })
  it('only a node that does not answer can be given up; then its steps stay until the note is closed, and the others can be changed', () => {
    expect(['running', 'no_answer', 'applied', 'failed', 'ended'].map((s) => seen(W(s)).endable)).toEqual([false, true, false, false, false])
    expect(seen(W('no_answer'), LOST).endable).toBe(false)
    const v = seen(W('ended', { detail: stopped('node3') }), { at: T + 9999 })
    expect(v).toMatchObject({ urgent: true, closable: true, steps: RECOVERY, status: { tone: 'warn', label: 'Not waited for: node3', why: ['node3 has not answered. Overvisor stops waiting for it. A change on another node still needs every node online.', 'Ended 14:02:11 UTC.'] } })
    expect(blocks({ watch: W('ended'), pending: null })).toBeNull()
  })
  it('a record that cannot be read: said, and nothing can be changed', () => {
    const w = toWatch(null, 'The record /x cannot be read.')
    expect(seen(w)).toMatchObject({ urgent: true, closable: false, endable: false, steps: [], status: { tone: 'bad', why: ['The record /x cannot be read.'] } })
    expect(blocks({ watch: w, pending: null })).toBe('The record of the last apply cannot be read')
    expect(seen(w, LOST)).toMatchObject({ silent: false })
  })
  it('a state that has no word here is unknown, and still blocks', () => {
    expect(seen(W('something')).status).toMatchObject({ tone: 'unknown', label: 'Unknown state: node3' })
    expect(blocks({ watch: W('something'), pending: null })).toBeTruthy()
  })
  it('Overvisor does not answer: that, with the steps the page kept', () => {
    expect(seen(W('running'), LOST)).toMatchObject({ silent: true, urgent: true, steps: RECOVERY, status: { tone: 'warn', label: 'Overvisor does not answer' } })
    expect(seen(W('no_answer'), LOST).status.why.join(' ')).toContain('node3')
    expect(seen(W('running'), { ...LOST, failures: 1 }).silent).toBe(false)
    expect(seen(null, LOST)).toBeNull()
    expect(seen(null, { ...LOST, pending: { op: 'apply', what: 'node4', node: 'node4', steps: RECOVERY } })).toMatchObject({ silent: true, node: 'node4', steps: RECOVERY })
    expect(seen(null, { ...LOST, kept: { watch: W('running'), at: T, pending: null } })).toMatchObject({ silent: true, node: 'node3' })
    expect(seen(W('running'), { failures: 5, error: { kind: 'signed_out', message: 'Sign in again' } })).toMatchObject({ silent: false, steps: RECOVERY, status: { tone: 'unknown', label: 'Not known how it goes: node3' } })
  })
  it('an apply whose answer was lost is "sent, not known"', () => {
    expect(seen(null, { pending: { op: 'apply', what: 'node4', node: 'node4', steps: RECOVERY, lost: true } })).toMatchObject({ steps: RECOVERY, status: { tone: 'unknown', label: 'Sent, not known: node4' } })
  })
  it('running, no answer and a request under way let no node be changed; the ended ones do', () => {
    expect(['running', 'no_answer', 'applied', 'failed'].map((s) => !!blocks({ watch: W(s), pending: null }))).toEqual([true, true, false, false])
    expect(blocks({ watch: null, pending: { what: 'node4', node: 'node4' } })).toBe('Waiting for node4 after an apply')
  })
})

describe('asking', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())
  it('goes on every 2 s while there is no answer, and tells the pages when it has ended', async () => {
    let now = { watch: W('no_answer'), at: T }
    const read = vi.fn(async () => now), changed = vi.fn()
    const w = netWatcher({ read, changed })
    const stop = w.start()
    await vi.advanceTimersByTimeAsync(4100)
    expect(read).toHaveBeenCalledTimes(3)
    now = { watch: W('applied'), at: T + 1 }
    await vi.advanceTimersByTimeAsync(2000)
    expect(changed).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(10_000)
    expect(read).toHaveBeenCalledTimes(4)
    stop()
  })
  it.each(['failed', 'ended'])('%s: the steps are kept over a reload too, until the note is closed; "applied" is not kept for good', async (state) => {
    let text = null
    const memory = { get: () => text, set: (t) => { text = t } }
    const a = netWatcher({ read: async () => ({ watch: W(state), at: T + 9999 }), memory })
    const stop = a.start()
    await vi.advanceTimersByTimeAsync(10)
    stop()
    const b = netWatcher({ read: async () => { throw new Error('gone') }, memory })
    const end = b.start()
    await vi.advanceTimersByTimeAsync(2100)
    expect(viewOf(b.state())).toMatchObject({ node: 'node3', steps: RECOVERY, closable: true, over: true })
    end()
    a.close(W(state).id)
    expect(text).toBeNull()
    const c = netWatcher({ read: async () => ({ watch: W('applied'), at: T + 9999 }), memory })
    const off = c.start()
    await vi.advanceTimersByTimeAsync(10)
    expect(text).toBeNull()
    off()
  })
  it('an apply whose answer was lost blocks every node until its own watch is there', async () => {
    let now = W('failed')
    const w = netWatcher({ read: async () => ({ watch: now, at: T }) })
    const stop = w.start()
    await vi.advanceTimersByTimeAsync(10)
    w.sending({ op: 'apply', what: 'an apply on node3', node: 'node3', steps: RECOVERY })({ unknown: true })
    await vi.advanceTimersByTimeAsync(2100)
    expect(viewOf(w.state())).toMatchObject({ id: 'pending', status: { label: 'Sent, not known: node3' } })
    expect(blocks(w.state())).toBe('Waiting for node3 after an apply')
    now = W('running', { started: T })
    await vi.advanceTimersByTimeAsync(2100)
    expect(viewOf(w.state()).status.label).toBe('Applying: node3')
    stop()
  })
  it('a record that cannot be read is said at once, also while an apply is waited for whose answer was lost', async () => {
    let now = null
    const w = netWatcher({ read: async () => ({ watch: now, at: Date.now() / 1000 }) })
    const stop = w.start()
    await vi.advanceTimersByTimeAsync(10)
    w.sending({ op: 'apply', what: 'an apply on node3', node: 'node3', steps: RECOVERY })({ unknown: true })
    now = toWatch(null, 'It cannot be read.')
    await vi.advanceTimersByTimeAsync(2100)
    expect(viewOf(w.state()).status.label).toBe('The last apply is not known')
    stop()
  })
  it('keeps the steps over a reload of the page', async () => {
    let text = null
    const memory = { get: () => text, set: (t) => { text = t } }
    const a = netWatcher({ read: async () => ({ watch: W('running'), at: T }), memory })
    const stop = a.start()
    await vi.advanceTimersByTimeAsync(10)
    stop()
    const b = netWatcher({ read: async () => { throw new Error('gone') }, memory })
    const end = b.start()
    await vi.advanceTimersByTimeAsync(2100)
    expect(viewOf(b.state())).toMatchObject({ silent: true, node: 'node3', steps: RECOVERY })
    end()
  })
})
