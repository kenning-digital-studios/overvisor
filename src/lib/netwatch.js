// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: what happens after an apply of a node's network, as every tab of the Network page sees it, whoever applied it and
// after a reload too. The API asks the node; this only asks the API. The steps for the node's console come with the answer and are kept here: when the node that was cut
// off carries Overvisor, or the way to it, nothing answers any more.
// SDN-01 phase 2: an apply of SDN has the same watch, about every node at once (`kind: 'sdn'`); its steps come per node.
import { IS_LIVE, getNetworkWatch } from '../data'
import { currentCluster, onClusterLost } from './cluster'
import { LOST_FOR, createWatcher, stored, useWatcher } from './fwwatch'
import { invalidate } from './invalidate'
import { formatSince } from './time'

/** @typedef {{ text: string, command: string|null, lines: string[]|null }} RecoveryStep */
export const GOING = ['running', 'no_answer']
const ENDED = ['applied', 'failed', 'ended'] // 'ended': an admin waits no longer
const UNREAD = 'unread' // of this page: the API cannot read its record of the last apply, and refuses every change until somebody has looked
const SILENT = 2 // answers in a row that did not come
const SHOWN = 120 // s: how long "Applied" stays

/** @typedef {{ node: string, steps: RecoveryStep[] }} Recovery */
const isSdn = (x) => x?.kind === 'sdn'
/** What an apply was of, in the words of the page. */
const nameOf = (x) => (isSdn(x) ? 'SDN' : x.node)
/** "node2, node4 have not". @param {any} silent of an apply of SDN: the nodes that did not answer in the last round */
const notAnswered = (silent) => (!Array.isArray(silent) || !silent.length ? 'Not every node has' : `${silent.join(', ')} ${silent.length > 1 ? 'have' : 'has'} not`)
/** Beside the names of an apply of SDN: the API's own text has those of the moment when the first ones went silent, and some may be back. */
const ASKED_ON = 'Overvisor goes on asking by every way that answered before the apply, and sends nothing to repair it: do that on the node\'s own console.'
const recoveryList = (list) => (Array.isArray(list) ? list.filter((r) => r && typeof r.node === 'string' && Array.isArray(r.steps) && r.steps.length) : [])
/** The steps of each node, whichever kind of apply it was. @returns {Recovery[]} */
const recoveriesOf = (x) => recoveryList(x.recoveries ?? (x.steps?.length ? [{ node: x.node, steps: x.steps }] : []))

/** The answer of `GET /network/watch` as createWatcher keeps it. @param {any} w @param {string|null} [blocked] said in place of a watch when its record cannot be read */
export const toWatch = (w, blocked = null) => (!w && blocked ? { id: UNREAD, op: 'apply', what: 'an apply', node: null, state: UNREAD, detail: blocked, steps: [], failed: [], started: 0, ended: null } : isSdn(w) ? { ...w, id: `sdn/${w.started}`, op: 'apply', what: 'an apply of SDN', node: null, steps: [], recoveries: recoveryList(w.recovery), failed: [], ended: ENDED.includes(w.state) ? w.since ?? w.started : null }
  : w ? { ...w, id: `${w.node}/${w.started}`, op: 'apply', what: `an apply on ${w.node}`, steps: Array.isArray(w.recovery) ? w.recovery : [], failed: [], ended: ENDED.includes(w.state) ? w.since ?? w.started : null } : null)

/** What there is to say; null: nothing. urgent: it stands in the page with its steps open; over: the apply has ended, one way or the other. @param {any} s the state of the watcher */
export function viewOf({ watch: w, at, failures, error, pending, closed = null, kept = null }) {
  const going = !!w && w.state !== UNREAD && !ENDED.includes(w.state)
  const gone = failures >= SILENT && error?.kind !== 'signed_out'
  if (gone && !w && !pending && kept) return viewOf({ ...kept, failures, error, closed })
  const fresh = w?.state === 'applied' && at != null && at - w.ended <= SHOWN
  const base = { kind: 'node', recoveries: [], silent: false, urgent: false, closable: false, endable: false }
  if (gone && (pending || going || fresh)) {
    const of = pending ?? w
    return { ...base, id: pending ? 'pending' : w.id, kind: of.kind ?? 'node', node: of.node, silent: true, urgent: true, steps: of.steps ?? [], recoveries: recoveriesOf(of),
      status: { tone: 'warn', label: 'Overvisor does not answer', why: [`${fresh && !pending ? (isSdn(of) ? 'SDN was applied and every node had answered.' : `${of.node} was applied and had answered.`) : `It is not known how ${isSdn(of) ? 'the apply of SDN' : `the apply on ${of.node}`} went.`} This page keeps asking.`] } }
  }
  if (pending?.lost) return { ...base, id: 'pending', kind: pending.kind ?? 'node', node: pending.node, urgent: true, steps: pending.steps ?? [], recoveries: recoveriesOf(pending), status: { tone: 'unknown', label: `Sent, not known: ${nameOf(pending)}`, why: ['The answer was lost. It is not sent again.'] } }
  if (w?.state === UNREAD) return { ...base, id: UNREAD, node: null, urgent: true, steps: [], status: { tone: 'bad', label: 'The last apply is not known', why: [w.detail] } }
  if (!w || (closed === w.id && !going) || (w.state === 'applied' && !fresh)) return null
  const time = (t) => formatSince(t, at)
  const more = w.detail ? [w.detail] : []
  const by = `Since ${time(w.started)}${w.by ? `, by ${w.by}` : ''}.`
  const say = (tone, label, why, rest = {}) => ({ ...base, id: w.id, kind: isSdn(w) ? 'sdn' : 'node', node: w.node, steps: w.steps, recoveries: recoveriesOf(w), over: ENDED.includes(w.state), status: { tone, label: `${label}: ${nameOf(w)}`, why }, ...rest })
  if (going && failures >= SILENT) return say('unknown', 'Not known how it goes', [`${error?.message ?? error}.`], { urgent: true })
  switch (w.state) {
    case 'running': return say('unknown', 'Applying', [by, ...more])
    case 'no_answer': if (isSdn(w) && Array.isArray(w.silent)) return w.silent.length ? say('bad', 'No answer', [`${notAnswered(w.silent)} answered since the apply at ${time(w.started)}.`, ...(w.detail ? [ASKED_ON] : [])], { urgent: true, endable: true })
      : say('warn', 'Not checked to the end', ['Every node answers again. Overvisor still checks.', `Since ${time(w.started)}.`])
      return say('bad', 'No answer', [`${notAnswered(isSdn(w) ? w.silent : [w.node])} answered since the apply at ${time(w.started)}.`, ...more], { urgent: true, endable: true })
    case 'applied': return say('good', 'Applied', [w.detail ?? (isSdn(w) ? 'Every node answers.' : `${w.node} answers.`), `Seen ${time(w.ended)}.`], { closable: true })
    // several things are `failed`: an error of the task, a change that is still staged, a node that has left the cluster. Only the API knows which
    case 'failed': return say('bad', 'Failed', [w.detail ?? 'Overvisor did not say why.', `Since ${time(w.ended)}.`], { urgent: true, closable: true })
    case 'ended': return say('warn', 'Not waited for', [w.detail ?? stopped(isSdn(w) ? null : w.node), `Ended ${time(w.ended)}.`], { urgent: true, closable: true })
    default: return say('unknown', 'Unknown state', [by, ...more], { urgent: true })
  }
}

/** What it means to wait no longer. @param {string|null} node null: an apply of SDN */
export const stopped = (node) => (node === null ? 'Not every node has answered. Overvisor stops waiting. Another change still needs every node online.' : `${node} has not answered. Overvisor stops waiting for it. A change on another node still needs every node online.`)

/** Why no node of this cluster can be changed now; null: nothing is under way. @param {any} s */
export function blocks({ watch: w, pending }) {
  if (!pending && w?.state === UNREAD) return 'The record of the last apply cannot be read'
  const of = pending ?? (w && !ENDED.includes(w.state) ? w : null)
  return !of ? null : isSdn(of) ? 'Waiting for every node after an apply of SDN' : `Waiting for ${of.node} after an apply`
}

/** @param {any} o as createWatcher */
export const netWatcher = (o) => createWatcher({ lostFor: LOST_FOR, lasting: (w) => ['failed', 'ended'].includes(w.state), ...o, going: GOING, passed: 'applied' })

const watchers = new Map()
onClusterLost((cid) => { watchers.delete(cid) })
/** The one of a cluster. */
export function netWatcherOf(cid = currentCluster()) {
  if (!watchers.has(cid)) {
    const closed = stored(`pm:net-watch-closed:${cid}:v1`)
    watchers.set(cid, netWatcher({ read: () => getNetworkWatch().then((d) => ({ watch: toWatch(d.watch, d.blocked), at: d.at })), changed: () => invalidate(), live: IS_LIVE, closed: closed.get(), keep: closed.set, memory: stored(`pm:net-watch-going:${cid}:v1`) }))
  }
  return watchers.get(cid)
}
export const useNetWatch = (cid = currentCluster()) => useWatcher(netWatcherOf(cid))
