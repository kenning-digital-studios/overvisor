// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: the check that Overvisor makes after a change of what reaches the nodes, as every page of the cluster's network sees it: whoever made the
// change, and after a reload too. The API makes the check and takes the change back; this only asks it. When nothing answers any more while a check runs or a
// write is under way, the page says so with the steps for the nodes' consoles, all from what it already has.
import { useEffect, useReducer } from 'react'
import { IS_LIVE, getFirewallWatch } from '../data'
import { currentCluster, onClusterLost } from './cluster'
import { UNTESTED, recovery } from './fwdoors'
import { invalidate } from './invalidate'

/** @typedef {{ id: string, op: string, what: string, state: string, failed: string[], detail: string|null, steps: import('./fwdoors').Step[], by_hand?: import('./fwdoors').Step[], started: number, until: number|null, ended: number|null }} Watch */
/** @typedef {{ op: string, what: string, back?: string|null, lost?: boolean, before?: string|null, sent?: number|null, since?: number }} Pending  back: how it is taken back in Proxmox (`backOf`); before: the
 *   id of the watch that was there when it was sent, which says nothing about it; sent: when it was sent, by the API's clock (`mark`); since: ms, when it was sent, or when its answer was lost */
/** @typedef {{ watch: Watch|null, at: number|null, failures: number, error: any, pending: Pending|null, heard?: number|null, closed?: string|null, kept?: { watch: Watch|null, at: number|null, pending: Pending|null }|null }} WatchState
 *   by_hand: while it runs, the steps for the case that nothing answers any more: the page keeps them, because it may not reach the API again
 *   at: the API's clock at the last answer; heard: ms, this browser's clock at the last answer that had the API's; failures: in a row; pending: a write that is under way, or whose answer was lost; kept: what was under way when the page was loaded again,
 *   as this browser remembers it, until the first answer: it is said only when nothing answers */

export const RUNNING = ['running', 'undo_waiting', 'undoing']
const FAST = 2000, SLOW = 15_000, PATIENCE = 5000 // ms: while a check runs, else, and for one answer
const SILENT = 2 // answers in a row that did not come
const SHOWN = 120 // s: how long "checked" stays
export const LOST_FOR = 60_000 // ms: how long the API may still begin a write whose answer was lost. It reads the whole cluster first
const REMEMBERED = 86_400_000 // ms: the API forgets a check after a day too

const STATES = {
  running: ['unknown', 'Checking the last change'], passed: ['good', 'Last change checked'], undone: ['warn', 'Change taken back'], undo_waiting: ['bad', 'Change cannot be taken back yet'], undoing: ['warn', 'Taking the change back'],
  undo_failed: ['bad', 'Change not taken back'], changed: ['bad', 'Change not taken back'], superseded: ['none', 'Check ended'], interrupted: ['unknown', 'Check not finished'],
}

/**
 * Is this watch about something that began before the write that `m` marks? Then it does not say how that write went. The page may have last asked 15 s before
 * it, so the watch that it knew is not enough. A second is left to the clocks. A watch without a start (netwatch.js, UNREAD) is about no write in particular.
 * @param {Watch|null} w @param {{ before?: string|null, sent?: number|null }} m
 */
export const isEarlier = (w, m) => (w?.id ?? null) === (m.before ?? null) || (!!w?.started && m.sent != null && w.started < m.sent - 1)

/** What there is to say; null: nothing. @param {WatchState} s */
export function viewOf({ watch: w, at, failures, error, pending, closed = null, kept = null }) {
  const running = !!w && RUNNING.includes(w.state)
  const gone = failures >= SILENT && error?.kind !== 'signed_out'
  if (gone && !w && !pending && kept) return viewOf({ ...kept, failures, error, closed })
  // a loss right after a check that passed can still come from the change: then the page does not go on saying that all nodes answer
  const fresh = w?.state === 'passed' && at != null && w.ended != null && at - w.ended <= SHOWN
  if (gone && (pending || running || fresh)) {
    // what is under way now, and not a check from before it
    const of = pending ?? w
    const own = pending ? [] : w.steps.length ? w.steps : w.by_hand ?? []
    const said = pending ? 'It is not known whether the last change was saved' : running ? 'The check of the last change has not ended' : 'The check of the last change had just passed'
    return { id: pending ? 'pending' : w.id, op: of.op, running: false, silent: true, closable: false, steps: own.length ? own : recovery(of.op, of.what, pending?.back), failed: [],
      status: { tone: 'warn', label: 'Overvisor does not answer', why: [`${said} (${of.what}). This page keeps asking. If the nodes do not answer either, follow the steps.`] } }
  }
  if (pending?.lost && !running) {
    // what is left to do after the change before it does not go away by this
    const steps = w && closed !== w.id ? w.steps ?? [] : []
    return { id: 'pending', op: pending.op, running: false, silent: false, closable: false, steps, failed: [],
      status: { tone: 'unknown', label: 'Not known whether the last change was saved', why: [`${pending.what}: the answer was lost. It is not sent again. Overvisor may still begin it.`,
        ...(steps.length ? [`The steps are those of the change before it: ${w.what}.`] : [])] } }
  }
  if (!w || (closed === w.id && !running)) return null
  if (w.state === 'passed' && !fresh && at != null && w.ended != null) return null
  const base = { id: w.id, op: w.op, running, silent: false, closable: !running && w.state !== 'passed', steps: w.steps ?? [] }
  if (running && failures >= SILENT) return { ...base, steps: [], status: { tone: 'unknown', label: 'Not known how the check goes', why: [`After ${w.what}. ${error?.message ?? error}.`] } }
  // these two say something else without the API's words or steps: the way back only begins, and there is nothing to take back
  const begins = w.state === 'undo_waiting' && !w.detail
  const [tone, label] = begins ? STATES.undoing : w.state === 'changed' && !w.steps.length ? ['warn', 'Change is not there any more'] : STATES[w.state] ?? ['unknown', 'Unknown state of the check']
  const why = w.state === 'running'
    ? [`After ${w.what}: Overvisor checks whether every node still answers and the cluster is whole. If not, it takes the change back.`, ...(w.failed.length ? [`Now: ${w.failed.join('; ')}.`] : [])]
    : w.state === 'passed' ? [`After ${w.what}: ${w.detail}`, `Not tested: ${UNTESTED}.`] : [w.detail ?? `After ${w.what}${w.failed.length ? `: ${w.failed.join('; ')}` : ''}.${begins ? ' Overvisor looks at the nodes once more, and then takes the change back.' : ''}`]
  return { ...base, status: { tone, label, why } }
}

/**
 * Asks how the check goes: every 2 s while one runs or a write is under way, else every 15 s, because somebody else can have made a change.
 * @param {{ read: () => Promise<{ watch: Watch|null, at: number|null }>, changed?: () => void, live?: boolean, closed?: string|null, keep?: (id: string) => void, memory?: { get: () => string|null, set: (text: string|null) => void }, going?: string[], passed?: string, lostFor?: number, lasting?: (w: Watch) => boolean }} o
 *   going, passed: the states in which it is still going on, and the one that says all is well (an apply of a node's network has others: netwatch.js)
 *   lostFor: ms that a write whose answer was lost is waited for while the watch is still the one from before it; 0: the next answer ends it
 *   lasting: has it ended with something left to do? Then it is remembered as well, until its note is closed
 *   changed: the firewall is another one than before; closed: the check whose note this person has closed; keep: remembers that; memory: keeps what is under way over a reload of the
 *   page, because to reload is the first thing a person does when nothing answers
 */
export function createWatcher({ read, changed = () => {}, live = true, closed = null, keep = () => {}, memory = { get: () => null, set: () => {} }, going: states = RUNNING, passed = 'passed', lostFor = 0, lasting = () => false }) {
  let written = memory.get() // what this page has written there, or found: that of another tab is not its to take away
  let s = /** @type {WatchState} */ ({ watch: null, at: null, failures: 0, error: null, pending: null, heard: null, closed, kept: rememberedIn(written) })
  let users = 0, timer = null, asked = 0, since = 0, first = true
  const listeners = new Set()
  const set = (more) => { s = { ...s, ...more }; if (!s.kept) remember(); listeners.forEach((l) => l()) }
  function remember() {
    const w = s.watch
    const going = s.pending || (w && (states.includes(w.state) || (w.state === passed && s.at != null && s.at - w.ended <= SHOWN) || (lasting(w) && s.closed !== w.id)))
    if (!going) { if (written != null && memory.get() === written) memory.set(null); written = null; return }
    written = JSON.stringify({ when: Date.now(), ...(s.pending ? { pending: s.pending } : { watch: w, at: s.at }) })
    memory.set(written)
  }
  const busy = () => !!s.pending || !!s.kept || (!!s.watch && states.includes(s.watch.state))
  /** The write that is still open after this answer. @param {Watch|null} now */
  function open(now) {
    // a page that was loaded again while a write was under way does not get its answer any more
    const p = s.pending ?? (s.kept?.pending ? { ...s.kept.pending, lost: true } : null)
    if (!p?.lost) return p
    return isEarlier(now, p) && Math.abs(Date.now() - p.since) < lostFor ? p : null
  }
  /** This moment, for `isEarlier`: the watch that is there, and the API's clock, which went on since its last answer; null: no answer had it. */
  const mark = () => ({ before: s.watch?.id ?? null, sent: s.heard == null ? null : s.at + (Date.now() - s.heard) / 1000 })
  const later = (ms) => { clearTimeout(timer); timer = users && live ? setTimeout(ask, ms) : null }

  async function ask() {
    clearTimeout(timer)
    const mine = ++asked
    let give
    try {
      const got = await Promise.race([read(), new Promise((_, no) => { give = setTimeout(() => no(new Error('No answer in time')), PATIENCE) })])
      if (mine < since) return // it began before something that is newer
      const was = s.watch, now = got.watch
      const other = !first && (was?.id !== now?.id || (was?.state !== now?.state && !!now && !states.includes(now.state)))
      first = false
      set({ watch: now, at: got.at ?? Date.now() / 1000, heard: got.at == null ? null : Date.now(), failures: 0, error: null, pending: open(now), kept: null })
      if (other) changed()
    } catch (error) {
      if (mine < since) return
      set({ failures: s.failures + 1, error })
    } finally {
      clearTimeout(give)
      if (mine === asked) later(busy() ? FAST : SLOW)
    }
  }
  /** Ask now; what is on its way counts no more. */
  const afresh = () => { since = asked + 1; if (users) ask() }

  return {
    state: () => s,
    mark,
    subscribe(l) { listeners.add(l); return () => listeners.delete(l) },
    /** The note about this check goes, for this person. @param {string} id */
    close(id) { keep(id); set({ closed: id }) },
    /** Asks now: something said that there is news. */
    look: afresh,
    /** Somebody looks. */
    start() {
      users += 1
      if (users === 1) ask()
      let on = true
      return () => { if (!on) return; on = false; users -= 1; if (!users) clearTimeout(timer) }
    },
    /** A write that reaches the nodes begins. What comes back is called when it has ended: with its watch, or that it was refused, or that its outcome is not known. @param {Pending} pending */
    sending(pending) {
      const mine = { ...pending, ...mark(), since: Date.now() }
      set({ pending: mine, kept: null })
      later(FAST)
      let on = true
      return ({ watch, unknown = false } = {}) => {
        if (!on) return
        on = false
        if (unknown) set({ pending: { ...mine, lost: true, since: Date.now() } })
        else { first = false; set({ pending: null, ...(watch ? { watch, failures: 0, error: null } : {}) }) }
        afresh()
      }
    },
  }
}

/** What was under way, from the text that `remember` wrote; null: nothing, or it is too old or makes no sense. @param {string|null} text */
function rememberedIn(text) {
  try {
    const { when, watch, at, pending } = JSON.parse(text)
    const one = pending ?? watch
    if (!(Math.abs(Date.now() - when) < REMEMBERED) || typeof one.op !== 'string' || typeof one.what !== 'string' || (!pending && !(Array.isArray(watch.steps) && Array.isArray(watch.failed)))) return null
    return { watch: watch ?? null, at: at ?? null, pending: pending ?? null }
  } catch { return null }
}

/** One text that this browser keeps; storage that is blocked: nothing is remembered. @param {string} name */
export const stored = (name) => ({
  get: () => { try { return localStorage.getItem(name) } catch { return null } },
  set: (text) => { try { if (text === null) localStorage.removeItem(name); else localStorage.setItem(name, text) } catch { /* the same */ } },
})

const watchers = new Map()
onClusterLost((cid) => { watchers.delete(cid) })
/** The one of a cluster. */
export function watcherOf(cid = currentCluster()) {
  if (!watchers.has(cid)) {
    const closed = stored(`pm:fw-watch-closed:${cid}:v1`)
    watchers.set(cid, createWatcher({ read: getFirewallWatch, changed: () => invalidate(), live: IS_LIVE, closed: closed.get(), keep: closed.set, memory: stored(`pm:fw-watch-going:${cid}:v1`),
      lostFor: LOST_FOR, lasting: (w) => !RUNNING.includes(w.state) && w.steps?.length > 0 }))
  }
  return watchers.get(cid)
}

/** @returns {WatchState} */
export const useWatch = (cid = currentCluster()) => useWatcher(watcherOf(cid))
/** @param {ReturnType<typeof createWatcher>} w @returns {WatchState} */
export function useWatcher(w) {
  const [, again] = useReducer((n) => n + 1, 0)
  useEffect(() => {
    const off = w.subscribe(again)
    const stop = w.start()
    again()
    return () => { off(); stop() }
  }, [w])
  return w.state()
}
