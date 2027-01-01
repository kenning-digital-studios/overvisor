// SPDX-License-Identifier: AGPL-3.0-or-later
// The sign-in to Proxmox where a cluster's changes need the person's own: the bar under the menu, the question after a refused change, and the button of
// a waiting job; and the same question for the fresh sign-in to Overvisor before a risky change (FRESH). The question is a modal dialog of its own, so it lies over whatever dialog is open and leaves that as it is.
import { KeyRound } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useClusters } from '../lib/clusters'
import { FRESH, askFor, clusterAsked, dismiss, signIn, signInHere, useSignin, useSigninState } from '../lib/pveSignin'
import Dialog from './Dialog'
import { Spinner, useWriteGate } from './Gated'
import { btnDisabled, btnNeutral, btnPrimary, muted } from './ui'

const wrap = '[overflow-wrap:anywhere]'
const SAID = {
  open: 'Waiting for the sign-in in the other window',
  ended: 'Not signed in yet',
  blocked: 'The browser blocked the window',
}

function Buttons({ cid, flow, first, small = false }) {
  const busy = flow?.phase === 'opening' || flow?.phase === 'leaving'
  const size = small ? '!px-2 !py-0.5 !text-xs' : ''
  return (
    <>
      {flow?.phase === 'blocked' && <button type="button" data-testid="pve-signin-here" className={`${btnNeutral} ${size}`} onClick={() => signInHere(cid)}>Leave this page to sign in</button>}
      <button ref={first} type="button" data-testid="pve-signin" aria-disabled={busy || undefined} className={`${btnPrimary} ${btnDisabled} ${size}`} onClick={() => signIn(cid)}>
        {busy && <Spinner className="h-3.5 w-3.5" />}{cid === FRESH ? 'Sign in again' : 'Sign in to Proxmox'}
      </button>
    </>
  )
}

/** How it goes, in one line; always there, so that a change is announced. */
function Says({ account, flow, className = '' }) {
  const bad = flow?.phase === 'failed' ? flow.error : !flow || flow.phase === 'ended' || flow.phase === 'open' ? account?.problem : null
  return (
    <span role="status" data-testid="pve-signin-says" className={`min-w-0 ${wrap} ${className}`}>
      {flow && !bad && SAID[flow.phase] && <span className={muted}>{SAID[flow.phase]}{flow.phase === 'blocked' ? '. Leaving this page loses what is not saved.' : ''}</span>}
      {bad && <span className="text-rose-800 dark:text-rose-300">{bad}</span>}
    </span>
  )
}

/** Under the menu on every page of the cluster, for a person who may change things there. */
export function SigninBar({ cid, name }) {
  const gate = useWriteGate()
  const { account, needed, flow } = useSignin(gate.allowed ? cid : null)
  if (!needed) return null
  return (
    <section aria-label="Proxmox sign-in" data-testid="pve-signin-bar" className="border-b border-slate-200 bg-slate-100 text-sm dark:border-white/[0.08] dark:bg-well">
      <div className="mx-auto flex max-w-[1920px] flex-wrap items-center gap-x-3 gap-y-1 px-4 py-1.5 sm:px-6">
        <span className={`flex min-w-0 items-center gap-1.5 font-medium ${wrap}`}><KeyRound aria-hidden="true" className="h-4 w-4 shrink-0" />Changes on {name} need your Proxmox sign-in</span>
        <Buttons cid={cid} flow={flow} small />
        <Says account={account} flow={flow} className="text-xs" />
      </div>
    </section>
  )
}

function Question({ asked, last }) {
  const { list } = useClusters()
  const cid = clusterAsked(asked, list)
  useEffect(() => { askFor(cid) }, [cid])
  const { account, flow } = useSignin(cid)
  const fresh = cid === FRESH, stronger = useSigninState().answers[FRESH]?.data.mode === 'acrs'
  const first = useRef(null)
  const [before] = useState(() => (document.activeElement === document.body ? last.current : document.activeElement)) // a button that is disabled while it sends has lost the focus
  useEffect(() => {
    first.current?.focus() // after showModal, which would take the Close button
    return () => { if (before instanceof HTMLElement && before.isConnected) before.focus({ preventScroll: true }) } // to the button that was pressed
  }, [before])
  return (
    <Dialog open onClose={dismiss} labelledBy="pve-signin-title" title={fresh ? 'Sign in again to go on' : 'Sign in to Proxmox'}
      footer={<><button type="button" className={btnNeutral} onClick={dismiss}>Cancel</button><Buttons cid={cid} flow={flow} first={first} /></>}>
      <div className="space-y-2 text-sm" data-testid="pve-signin-question">
        {fresh ? <p>Deleting, restoring and network or firewall changes need a sign-in from the last 10 minutes.{stronger && ' Your organisation asks for a stronger sign-in for this.'}</p> : <p className={wrap}>Changes on {list.find((c) => c.id === cid)?.name ?? cid} need your Proxmox sign-in. Nothing was changed.</p>}
        <Says account={account} flow={flow} />
      </div>
    </Dialog>
  )
}

/** Once a page: the question, when a change was refused for want of a sign-in. */
export function SigninQuestion() {
  const { asked } = useSigninState()
  const last = useRef(null)
  useEffect(() => {
    const seen = (e) => { last.current = e.target }
    document.addEventListener('focusin', seen)
    return () => document.removeEventListener('focusin', seen)
  }, [])
  return asked && <Question asked={asked} last={last} />
}

/** In place of what was not read for want of the sign-in: the button and how it goes. `error`: the refusal, which can name another cluster. */
export function SigninHere({ cid, error = null }) {
  const { list } = useClusters()
  const at = error ? clusterAsked({ cid, body: error.body }, list) : cid
  const { account, flow } = useSignin(at)
  if (account?.signedIn) return null
  return <span data-testid="signin-here" className="inline-flex flex-wrap items-center gap-2"><Buttons cid={at} flow={flow} small /><Says account={account} flow={flow} className="text-xs" /></span>
}

/** The backup storages that were not read for this person, or not whole: a line for each, and one button where the sign-in helps. @param {{ unread?: import('../lib/backups').Unread[]|null, cid: string }} p */
export function UnreadBackups({ unread, cid }) {
  if (!unread?.length) return null
  return (
    <div data-testid="backups-unread" className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-xl bg-slate-100 px-3 py-2 text-sm text-slate-800 ring-1 ring-inset ring-slate-300 dark:bg-white/5 dark:text-slate-200 dark:ring-white/15">
      <ul className={`min-w-0 ${wrap}`}>{unread.map((u) => <li key={u.storage} data-state={u.state}>{u.text}</li>)}</ul>
      {unread.some((u) => u.state === 'sign_in') && <SigninHere cid={cid} />}
    </div>
  )
}

/** At a job that waits for the sign-in of the person who looks at it. */
export function JobSignin({ job, cid, className = '' }) {
  const waits = job.own && job.waits
  const { account, flow } = useSignin(waits ? cid : null)
  if (!waits || account?.signedIn) return null
  return <span data-testid="job-signin" className={`flex flex-wrap items-center gap-2 text-sm ${className}`}><Buttons cid={cid} flow={flow} small /><Says account={account} flow={flow} className="text-xs" /></span>
}
