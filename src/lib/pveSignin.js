// SPDX-License-Identifier: AGPL-3.0-or-later
// The person's sign-in to Proxmox where a cluster's changes need it: what the API says of it, the small window it opens in, and the question after a
// refused change. One store for the bar, the question and a waiting job, so all of them show the same.
// The fresh sign-in to Overvisor before a risky change goes the same way: it is kept here as FRESH, in the place of a cluster.
import { useEffect, useRef, useSyncExternalStore } from 'react'
import { getFreshSignin, getPveSignin, opsFor } from '../data'
import { noteRefusal, onSigninNeeded } from '../data/ops'
import { currentCluster, onClusterLost } from './cluster'
import { invalidate } from './invalidate'
import { accountOf, signinAddress } from './personPve'
import { startPolling } from './polling'

export const ASK_MS = 2000
const IDLE_MS = 60_000
/** The API ends a sign-in under way after this time. */
export const MOST_MS = 5 * 60_000
const SIZE = 'popup,width=520,height=720'
/** No cluster can have this name. */
export const FRESH = '*'
export const donePath = (cid) => (cid === FRESH ? `/c/${currentCluster()}/signed-in/fresh` : `/c/${cid}/signed-in`)
/** Begins a sign-in: the provider's address. @param {string} cid @param {string} back */
const begin = async (cid, back) => signinAddress((await (cid === FRESH ? opsFor(currentCluster()).freshSignIn(back) : opsFor(cid).pveSignIn(back)))?.go)

/**
 * `answers`: by cluster, as getPveSignin gives them. `asked`: the change that was refused, { cid, body }. `flow`: the sign-in under way, { cid, phase, error }:
 * opening, open (its window is), blocked (the browser opened none), leaving (this page goes), ended (no window, nobody signed in), failed. `changed` counts sign-ins and sign-outs.
 */
const START = { answers: {}, asked: null, flow: null, changed: 0 }
let state = START
let win = null, timer = null, begun = 0, reads = 0
const shown = new Map() // cid -> the number of the read on screen
const subs = new Set()
const set = (more) => { state = { ...state, ...more }; subs.forEach((f) => f()) }

/** Somebody signed in or out: what Proxmox shows only to this person is read again. `again` false: the page has only just learnt how it is. */
function turned(again = true) {
  set({ changed: state.changed + 1 })
  if (again) invalidate()
}

const signedIn = (cid) => !!accountOf(state.answers[cid], Date.now())?.signedIn

/** The console's other pages in this browser hear of a sign-in or sign-out at once. */
let channel = null
function others() {
  if (!channel && typeof BroadcastChannel !== 'undefined') {
    channel = new BroadcastChannel('pm:pve-signin')
    channel.onmessage = (e) => { if (Object.hasOwn(state.answers, e.data)) read(e.data).catch(() => {}) }
  }
  return channel
}
/** @param {string} cid */
export const tellOthers = (cid) => { others()?.postMessage(cid) }

function stop() {
  clearInterval(timer)
  timer = null
  win = null
}

/** Closes the window of a sign-in, but not one that is back from the provider: a person can be at work in it. */
function closeWindow() {
  try { if (win.location.origin === window.location.origin) return } catch { /* it is at the provider */ }
  try { win?.close() } catch { /* gone */ }
}

/** Reads the state now. An answer that was asked for before the one on screen is dropped. @param {string} cid */
export async function read(cid) {
  const mine = ++reads
  const answer = await (cid === FRESH ? getFreshSignin() : getPveSignin(cid))
  if (mine < (shown.get(cid) ?? 0)) return
  shown.set(cid, mine)
  const was = signedIn(cid), first = !Object.hasOwn(state.answers, cid)
  set({ answers: { ...state.answers, [cid]: answer } })
  const now = signedIn(cid)
  if (was !== now) turned(!first && cid !== FRESH) // what Proxmox shows is the same after a fresh one
  if (!now) return
  if (state.flow?.cid === cid) { // its window closes itself (src/pages/SignedIn.jsx)
    closeWindow()
    stop()
    set({ flow: null })
  }
  if (state.asked?.cid === cid && mine > state.asked.after) set({ asked: null })
}

/** Asks every 2 s. A window that looks closed can still be open (a provider may cut it off from this page), so asking goes on for as long as the sign-in can end. */
function watch(cid) {
  let busy = false
  timer = setInterval(async () => {
    if (busy) return
    busy = true
    const closed = !win || win.closed
    const over = Date.now() - begun > MOST_MS
    const mine = timer
    await read(cid).catch(() => {})
    busy = false
    if (timer !== mine) return
    if (closed && state.flow.phase === 'open') set({ flow: { cid, phase: 'ended', error: null } })
    if (over) { stop(); set({ flow: { cid, phase: 'ended', error: null } }) }
  }, ASK_MS)
}

/** To be called by the click itself: only then does the browser open a window. @param {string} cid */
export async function signIn(cid) {
  if (state.flow?.phase === 'opening' || state.flow?.phase === 'leaving') return
  closeWindow()
  stop()
  const w = window.open('', '_blank', SIZE)
  if (!w || w.closed) { set({ flow: { cid, phase: 'blocked', error: null } }); return }
  win = w
  try {
    w.opener = null // as "noopener", which would not tell whether a window was opened
    set({ flow: { cid, phase: 'opening', error: null } })
    const to = await begin(cid, donePath(cid))
    if (win !== w) return // signed in meanwhile on another page
    begun = Date.now()
    if (!w.closed) w.location.replace(to)
    set({ flow: { cid, phase: 'open', error: null } })
    watch(cid)
  } catch (e) {
    try { w.close() } catch { /* gone */ }
    if (win !== w) return
    stop()
    set({ flow: { cid, phase: 'failed', error: String(e?.message ?? e) } })
  }
}

/** Without a window: this page goes to the provider and comes back. @param {string} cid */
export async function signInHere(cid) {
  if (state.flow?.phase === 'leaving') return
  set({ flow: { cid, phase: 'leaving', error: null } })
  try {
    window.location.assign(await begin(cid, window.location.pathname + window.location.search))
  } catch (e) {
    set({ flow: { cid, phase: 'failed', error: String(e?.message ?? e) } })
  }
}

/** Before something large is sent: the API refuses it before it has read it all, which a browser can show as a broken connection. Asks and throws as after a refusal. @param {string|null} cid */
export async function signinFirst(cid) {
  const needs = () => state.answers[cid]?.data.changes === 'person'
  if (!cid || (state.answers[cid] !== undefined && !needs())) return
  await read(cid).catch(() => {}) // not known: the API decides
  if (!needs() || signedIn(cid)) return
  const body = { code: 'pve_signin', detail: 'Sign in to Proxmox first. Nothing was sent.' }
  noteRefusal(cid, 409, body)
  throw Object.assign(new Error(body.detail), { status: 409, code: body.code, body })
}

/** The question is closed without a sign-in. */
export const dismiss = () => set({ asked: null })

/** The cluster that the API's sentence names: a move can need the sign-in on the other one. @param {{ cid: string, body: any }} asked @param {Array<{ id: string, name?: string }>} clusters */
export function clusterAsked({ cid, body }, clusters) {
  const named = /^Sign in to Proxmox on (.+) first$/.exec(typeof body?.detail === 'string' ? body.detail : '')?.[1]
  return (clusters.find((c) => c.id === named) ?? clusters.find((c) => c.name === named))?.id ?? cid
}
/** The question is about this cluster. @param {string} cid */
export const askFor = (cid) => { if (state.asked && state.asked.cid !== cid) set({ asked: { ...state.asked, cid } }) }

onSigninNeeded((at, body) => {
  const cid = body.code === 'fresh_signin' ? FRESH : at
  if (!cid) return
  set({ asked: { cid, body, after: reads } })
  read(cid).catch(() => {})
})
onClusterLost((cid) => {
  if (state.flow?.cid === cid) stop()
  const { [cid]: _gone, ...answers } = state.answers
  set({ answers, asked: state.asked?.cid === cid ? null : state.asked, flow: state.flow?.cid === cid ? null : state.flow })
})
if (typeof window !== 'undefined') {
  // Back from the provider's page by the browser's Back button: the page is shown as it was left.
  window.addEventListener('pageshow', (e) => { if (e.persisted && state.flow?.phase === 'leaving') set({ flow: null }) })
}

export const useSigninState = () => useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f) }, () => state)

/** Keeps the cluster's state fresh while it is used; a cluster without the setting is asked once. @param {string|null} cid null: not asked */
export function useSignin(cid) {
  const s = useSigninState()
  const answer = cid ? s.answers[cid] : null
  const account = accountOf(answer ?? null, Date.now())
  const off = answer === null || answer?.data.mode === 'off'
  useEffect(() => {
    if (!cid || off) return undefined
    others()
    const again = () => read(cid).then(() => true, () => false)
    const p = startPolling({ run: again, interval: IDLE_MS, immediate: true })
    const back = () => { if (!document.hidden) again() } // a phone shows the sign-in instead of this page
    document.addEventListener('visibilitychange', back)
    return () => { p.stop(); document.removeEventListener('visibilitychange', back) }
  }, [cid, off])
  const ends = account?.ends ?? null
  useEffect(() => {
    if (ends === null || !cid) return undefined
    const t = setTimeout(() => { turned(); read(cid).catch(() => {}) }, Math.max(0, ends - Date.now()) + 50)
    return () => clearTimeout(t)
  }, [cid, ends])
  return { account, needed: !!account && !account.signedIn && answer.data.changes === 'person', flow: s.flow?.cid === cid ? s.flow : null }
}

/** @param {any} error the refusal of a change or a read for want of the sign-in */
export const needsSignin = (error) => error?.body?.code === 'pve_signin'

/** Runs `again` once somebody has signed in after `error` asked for it. @param {any} error @param {() => void} again */
export function useAfterSignin(error, again) {
  const { changed } = useSigninState()
  const seen = useRef(changed)
  useEffect(() => {
    if (seen.current === changed) return
    seen.current = changed
    if (needsSignin(error) || error?.body?.code === 'fresh_signin') again()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [changed])
}

/** For tests. */
export function _resetSignin() { stop(); state = START; shown.clear() }
