// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the check after a change of what reaches the nodes: what the page says in each state, and what it says when nothing answers any more.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createWatcher, isEarlier, viewOf } from './fwwatch'

const W = (state, more = {}) => ({ id: 'w1', op: 'cluster_rule_add', what: 'a new rule 0 of the cluster', state, failed: [], detail: null, steps: [], started: 100, until: state === 'running' ? 130 : null, ended: null, ...more })
const seen = (watch, more = {}) => viewOf({ watch, at: 110, failures: 0, error: null, pending: null, ...more })
const STEPS = [{ text: 'On the console of every node: stop its firewall.', command: 'systemctl stop pve-firewall proxmox-firewall' }]

describe('what is said', () => {
  it('nothing without a watch', () => { expect(seen(null)).toBeNull() })
  it('running, and running with a first look that failed', () => {
    expect(seen(W('running'))).toMatchObject({ running: true, status: { tone: 'unknown', label: 'Checking the last change' }, steps: [], closable: false })
    expect(seen(W('running')).status.why[0]).toBe('After a new rule 0 of the cluster: Overvisor checks whether every node still answers and the cluster is whole. If not, it takes the change back.')
    expect(seen(W('running', { failed: ['node3 is offline'] })).status.why).toContain('Now: node3 is offline.')
  })
  it('passed says what was not tested, and only for a while', () => {
    const w = W('passed', { ended: 130, detail: 'All nodes answer, and the cluster is whole.' })
    expect(seen(w, { at: 135 })).toMatchObject({ running: false, status: { tone: 'good', label: 'Last change checked', why: ['After a new rule 0 of the cluster: All nodes answer, and the cluster is whole.', 'Not tested: SSH to the nodes, the admins\' addresses, whether corosync gets in after a restart.'] } })
    expect(seen(w, { at: 130 + 121 })).toBeNull()
  })
  it('taken back: the API\'s sentence with the reason, until somebody closes it', () => {
    const w = W('undone', { ended: 130, detail: 'After a new rule 0 of the cluster: node3 is offline. Overvisor has taken the change back.' })
    expect(seen(w, { at: 99999 })).toMatchObject({ closable: true, status: { tone: 'warn', label: 'Change taken back', why: [w.detail] } })
    expect(seen(w, { closed: 'w1' })).toBeNull()
    expect(seen(w, { closed: 'w0' })).not.toBeNull()
  })
  it.each([['undo_waiting', 'bad', false], ['undoing', 'warn', false], ['undo_failed', 'bad', true], ['changed', 'bad', true], ['superseded', 'none', true], ['interrupted', 'unknown', true], ['something', 'unknown', true]])('%s', (state, tone, closable) => {
    const v = seen(W(state, { detail: 'D.', steps: STEPS, ended: closable ? 130 : null }))
    expect(v.status.tone).toBe(tone)
    expect(v.status.why).toContain('D.')
    expect(v.steps).toBe(STEPS)
    expect(v.closable).toBe(closable)
  })
  it('nothing answers while it runs: that, and the steps, from what the page has', () => {
    const lost = { failures: 2, error: new Error('Cannot reach overvisor-api') }
    const v = seen(W('running'), lost)
    expect(v).toMatchObject({ silent: true, status: { tone: 'warn', label: 'Overvisor does not answer' }, closable: false })
    expect(v.steps.map((s) => s.command)).toEqual(['systemctl stop pve-firewall proxmox-firewall', 'pvecm expected 1', null, 'systemctl start pve-firewall proxmox-firewall'])
    expect(v.status.why.join(' ')).toContain('a new rule 0 of the cluster')
    expect(seen(W('running'), { ...lost, failures: 1 }).silent).toBe(false) // one lost answer is not silence
    expect(seen(W('undo_waiting', { steps: STEPS }), lost).steps).toBe(STEPS) // the API's own steps say more
    expect(seen(W('undone', { ended: 1, detail: 'D.' }), lost).silent).toBe(false) // it had ended
    expect(seen(null, lost)).toBeNull()
  })
  it('nothing answers: the exact steps that came with the running check go before the page\'s own', () => {
    const lost = { failures: 2, error: new Error('x') }
    expect(seen(W('running', { by_hand: STEPS }), lost).steps).toBe(STEPS)
    expect(seen(W('running', { by_hand: STEPS })).steps).toEqual([]) // while it answers there is nothing to do
    expect(seen(W('running', { by_hand: [] }), lost).steps).toHaveLength(4)
  })
  it('nothing answers right after a check that passed: that, with the steps, for as long as nothing answers; not when it had passed long before', () => {
    const lost = { failures: 2, error: new Error('x') }, w = W('passed', { ended: 130, detail: 'D.' })
    expect(seen(w, { ...lost, at: 135 })).toMatchObject({ silent: true, status: { tone: 'warn', label: 'Overvisor does not answer' } })
    expect(seen(w, { ...lost, at: 135 }).status.why[0]).toContain('had just passed')
    expect(seen(w, { ...lost, at: 251 })).toBeNull()
  })
  it('the two states without words of the API or without steps', () => {
    expect(seen(W('undo_waiting', { failed: ['node4 is offline'] })).status).toEqual({ tone: 'warn', label: 'Taking the change back', why: ['After a new rule 0 of the cluster: node4 is offline. Overvisor looks at the nodes once more, and then takes the change back.'] })
    expect(seen(W('changed', { detail: 'D.' })).status).toEqual({ tone: 'warn', label: 'Change is not there any more', why: ['D.'] })
  })
  it('nothing answers after a write whose answer was lost', () => {
    const pending = { op: 'enable', what: 'Turn on the firewall' }
    expect(seen(null, { pending })).toBeNull()
    const v = seen(null, { pending, failures: 2, error: new Error('x') })
    expect(v).toMatchObject({ silent: true, op: 'enable' })
    expect(v.steps[2].text).toBe('In Proxmox, Datacenter, Firewall, Options: set Firewall to No.')
    // a watch of an earlier change does not hide it
    expect(seen(W('passed', { ended: 105, detail: 'D.' }), { pending, failures: 2, error: new Error('x') }).op).toBe('enable')
  })
  it('a write whose answer was lost does not hide the steps of the change before it, unless its note was closed', () => {
    const pending = { op: 'enable', what: 'Turn on the firewall', lost: true }
    const w = W('undo_failed', { ended: 130, detail: 'D.', steps: STEPS })
    const v = seen(w, { pending })
    expect(v).toMatchObject({ id: 'pending', closable: false, steps: STEPS, status: { tone: 'unknown', label: 'Not known whether the last change was saved' } })
    expect(v.status.why).toEqual(['Turn on the firewall: the answer was lost. It is not sent again. Overvisor may still begin it.', 'The steps are those of the change before it: a new rule 0 of the cluster.'])
    for (const none of [seen(w, { pending, closed: 'w1' }), seen(W('passed', { ended: 105, detail: 'D.' }), { pending }), seen(null, { pending })]) {
      expect(none.steps).toEqual([])
      expect(none.status.why).toHaveLength(1)
    }
  })
  it('signed out is not silence of the cluster', () => {
    const v = seen(W('running'), { failures: 9, error: Object.assign(new Error('Signed out: reload the page to sign in again'), { kind: 'signed_out' }) })
    expect(v).toMatchObject({ silent: false, steps: [] })
    expect(v.status).toMatchObject({ tone: 'unknown', label: 'Not known how the check goes' })
  })
})

describe('asking', () => {
  beforeEach(() => { vi.useFakeTimers({ now: 1_000_000 }) })
  afterEach(() => { vi.useRealTimers() })
  const make = (answers) => {
    const read = vi.fn(() => { const a = answers.length > 1 ? answers.shift() : answers[0]; return a instanceof Error ? Promise.reject(a) : typeof a === 'function' ? a() : Promise.resolve({ watch: a, at: Date.now() / 1000 }) })
    const changed = vi.fn()
    return { read, changed, w: createWatcher({ read, changed, live: true }) }
  }
  const pass = (ms) => vi.advanceTimersByTimeAsync(ms)

  it('every 2 s while it runs, else every 15 s; nothing when nobody looks', async () => {
    const { read, w } = make([W('running'), W('running'), W('passed', { ended: 1004, detail: 'D.' })])
    const stop = w.start()
    await pass(0)
    expect(read).toHaveBeenCalledTimes(1)
    await pass(4000)
    expect(read).toHaveBeenCalledTimes(3)
    await pass(14_000)
    expect(read).toHaveBeenCalledTimes(3)
    await pass(2000)
    expect(read).toHaveBeenCalledTimes(4)
    stop()
    await pass(60_000)
    expect(read).toHaveBeenCalledTimes(4)
  })
  it('the page is read again when a check of a change has ended or somebody else has made one, not at the first look', async () => {
    const { changed, w } = make([W('running'), W('undone', { ended: 1002, detail: 'D.' }), W('undone', { ended: 1002, detail: 'D.' }), W('running', { id: 'w2' })])
    const stop = w.start()
    await pass(0)
    expect(changed).toHaveBeenCalledTimes(0)
    await pass(2000)
    expect(changed).toHaveBeenCalledTimes(1)
    await pass(15_000)
    expect(changed).toHaveBeenCalledTimes(1)
    await pass(15_000)
    expect(changed).toHaveBeenCalledTimes(2)
    stop()
  })
  it('an answer that began before a write says nothing about it', async () => {
    let answer
    const { w } = make([() => new Promise((ok) => { answer = () => ok({ watch: null, at: 1 }) }), W('running')])
    const stop = w.start()
    await pass(0)
    const end = w.sending({ op: 'cluster_rule_add', what: 'Add rule' })
    end({ watch: W('running') })
    answer()
    await pass(0)
    expect(w.state().watch.state).toBe('running')
    expect(w.state().pending).toBeNull()
    stop()
  })
  it('an answer that never comes counts as none after 5 s', async () => {
    const { w } = make([W('running'), () => new Promise(() => {})])
    const stop = w.start()
    await pass(0)
    await pass(2000 + 5000 + 2000 + 5000)
    expect(w.state().failures).toBe(2)
    expect(viewOf(w.state()).silent).toBe(true)
    stop()
  })
  it('a lost write stays in mind until the API has answered after it; a refused one does not', async () => {
    const { read, w } = make([null, new Error('x'), new Error('x'), W('running')])
    const stop = w.start()
    await pass(0)
    w.sending({ op: 'enable', what: 'Turn on the firewall' })({ unknown: true })
    expect(w.state().pending).toMatchObject({ op: 'enable' })
    await pass(0) // it asks at once
    expect(read).toHaveBeenCalledTimes(2)
    await pass(2000)
    expect(viewOf(w.state()).silent).toBe(true)
    await pass(2000)
    expect(w.state()).toMatchObject({ pending: null, failures: 0, watch: { state: 'running' } })
    w.sending({ op: 'enable', what: 'x' })({ refused: true })
    expect(w.state().pending).toBeNull()
    stop()
  })
  describe('over a reload', () => {
    const box = (text = null) => { const m = { text, get: () => m.text, set: vi.fn((t) => { m.text = t }) }; return m }
    const load = (memory, answers) => { const read = vi.fn(() => { const a = answers.length > 1 ? answers.shift() : answers[0]; return a instanceof Error ? Promise.reject(a) : Promise.resolve({ watch: a, at: Date.now() / 1000 }) }); return createWatcher({ read, memory }) }
    it('a running check: said once nothing answers, and forgotten at the first answer without one', async () => {
      const m = box()
      const one = load(m, [W('running', { by_hand: STEPS })])
      const stop = one.start()
      await pass(0)
      stop()
      const two = load(m, [new Error('x'), new Error('x'), null])
      const end = two.start()
      expect(viewOf(two.state())).toBeNull() // not known yet, so nothing is said from memory
      await pass(2000)
      expect(viewOf(two.state())).toMatchObject({ silent: true, steps: STEPS })
      await pass(2000)
      expect(viewOf(two.state())).toBeNull()
      expect(m.text).toBeNull()
      end()
    })
    it('a write under way keeps how it is taken back; a refused one is forgotten', async () => {
      const m = box()
      const one = load(m, [null])
      const stop = one.start()
      await pass(0)
      const end = one.sending({ op: 'cluster_rule_delete', what: 'Delete rule 1 of the cluster', back: 'if this rule is gone, add it again as rule 1: X' })
      const two = load(m, [new Error('x')])
      const off = two.start()
      await pass(2000)
      expect(viewOf(two.state()).steps[2].text).toBe('In Proxmox, Datacenter, Firewall: if this rule is gone, add it again as rule 1: X.')
      off()
      end()
      expect(m.text).toBeNull()
      stop()
    })
    it('what another tab has written stays, and what is older than a day or makes no sense counts as nothing', async () => {
      const m = box()
      const one = load(m, [null])
      const stop = one.start()
      m.text = 'of another tab'
      await pass(15_000)
      expect(m.text).toBe('of another tab')
      stop()
      const old = JSON.stringify({ when: Date.now() - 86_400_001, pending: { op: 'enable', what: 'x' } })
      for (const text of [old, '{', 'null', '{"when":1000000,"watch":{"op":"enable"}}', '{"when":1000000}']) expect(load(box(text), [null]).state().kept).toBeNull()
    })
  })
  it('a write that hangs: the steps come while it is still under way', async () => {
    const { w } = make([null, new Error('x')])
    const stop = w.start()
    await pass(0)
    w.sending({ op: 'enable', what: 'Turn on the firewall' })
    await pass(2500)
    expect(viewOf(w.state())).toBeNull() // one lost answer is not silence
    await pass(2000)
    expect(viewOf(w.state())).toMatchObject({ silent: true, op: 'enable' })
    stop()
  })
  // options, which both watchers of the app use (the firewall's check and the apply of a network)
  describe('a lost answer, waited for (lostFor)', () => {
    const box = (text = null) => { const m = { text, get: () => m.text, set: (t) => { m.text = t } }; return m }
    const load = (answers, more = {}) => createWatcher({ read: async () => ({ watch: answers.length > 1 ? answers.shift() : answers[0], at: Date.now() / 1000 }), lostFor: 60_000, ...more })
    const OLD = W('passed', { ended: 1000, detail: 'All nodes answer, and the cluster is whole.' })
    it('until the API has another watch: the one from before it says nothing about it', async () => {
      const w = load([OLD, OLD, OLD, W('running', { id: 'w2', started: Date.now() / 1000 + 1 })])
      const stop = w.start()
      await pass(0)
      w.sending({ op: 'cluster_rule_add', what: 'Add rule' })({ unknown: true })
      await pass(0)
      expect(w.state()).toMatchObject({ watch: { id: 'w1' }, pending: { lost: true, before: 'w1' } })
      expect(viewOf(w.state())).toMatchObject({ id: 'pending', op: 'cluster_rule_add', status: { tone: 'unknown', label: 'Not known whether the last change was saved' } })
      await pass(4000)
      expect(w.state()).toMatchObject({ pending: null, watch: { id: 'w2' } })
      stop()
    })
    it('a watch that began before it was sent is somebody else\'s, also when this page had not heard of it yet (LAST 2)', async () => {
      let now = null
      const t0 = Date.now() / 1000
      const w = createWatcher({ read: async () => ({ watch: now, at: Date.now() / 1000 }), lostFor: 60_000 })
      const stop = w.start()
      await pass(0)
      now = W('passed', { id: 'theirs', started: t0 + 3, ended: t0 + 8, detail: 'D.' }) // the page asks only every 15 s
      await pass(10_000)
      const mark = w.mark()
      expect(mark).toEqual({ before: null, sent: t0 + 10 })
      expect(isEarlier(now, mark)).toBe(true)
      w.sending({ op: 'enable', what: 'x' })({ unknown: true })
      await pass(4000)
      expect(w.state()).toMatchObject({ watch: { id: 'theirs' }, pending: { lost: true } })
      now = W('running', { id: 'own', started: t0 + 11 })
      await pass(2000)
      expect(w.state()).toMatchObject({ watch: { id: 'own' }, pending: null })
      stop()
    })
    it('without the API\'s clock only the watch that was there counts as an earlier one', async () => {
      const w = createWatcher({ read: async () => ({ watch: null, at: null }), lostFor: 60_000 })
      const stop = w.start()
      await pass(0)
      expect(w.mark()).toEqual({ before: null, sent: null })
      expect(isEarlier(W('passed'), w.mark())).toBe(false)
      expect(isEarlier(null, w.mark())).toBe(true)
      stop()
    })
    it('or for 60 s after the loss, and then no longer; without an answer of the API it does not end', async () => {
      const w = load([null])
      const stop = w.start()
      await pass(0)
      const end = w.sending({ op: 'enable', what: 'Turn on the firewall' })
      await pass(45_000) // a proxy gives up only then
      end({ unknown: true })
      await pass(58_000)
      expect(w.state().pending).toMatchObject({ lost: true })
      await pass(4000)
      expect(w.state().pending).toBeNull()
      stop()
    })
    it('a page that is loaded again meanwhile waits on, whether the answer was lost already or not', async () => {
      for (const lost of [true, false]) {
        const memory = box()
        const one = load([OLD], { memory })
        const stop = one.start()
        await pass(0)
        const end = one.sending({ op: 'enable', what: 'x' })
        if (lost) end({ unknown: true })
        await pass(0)
        stop()
        const two = load([OLD], { memory })
        const off = two.start()
        await pass(2000)
        expect(two.state()).toMatchObject({ kept: null, pending: { lost: true, before: 'w1' } })
        await pass(61_000)
        expect(two.state().pending).toBeNull()
        expect(memory.text ?? '').not.toContain('pending')
        off()
      }
    })
  })
  it('what has ended with something left to do (lasting) is remembered over a reload until its note is closed', async () => {
    const m = { text: null, get: () => m.text, set: (t) => { m.text = t } }
    const failed = W('undo_failed', { ended: 1000, detail: 'D.', steps: STEPS })
    const load = (read) => createWatcher({ read, memory: m, lasting: (w) => w.steps.length > 0 })
    const one = load(async () => ({ watch: failed, at: Date.now() / 1000 }))
    const stop = one.start()
    await pass(0)
    stop()
    const two = load(async () => { throw new Error('gone') })
    const off = two.start()
    await pass(2000)
    expect(viewOf(two.state())).toMatchObject({ closable: true, steps: STEPS, status: { label: 'Change not taken back' } })
    off()
    const three = load(async () => ({ watch: failed, at: Date.now() / 1000 }))
    const end = three.start()
    await pass(0)
    three.close('w1')
    expect(m.text).toBeNull()
    end()
  })
})
