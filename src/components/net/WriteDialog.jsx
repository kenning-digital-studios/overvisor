// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 and SDN-01, phase 2: the one dialog that stages a change, of a node's network (ChangeDialog.jsx) and of SDN (sdn/SdnDialog.jsx). It asks overvisor-api what the change
// would do (`check`) and shows before and after per value, and every reason that refuses it. The button sends exactly the request that was checked, and only when nothing was
// refused. When it is not known whether it was staged, or something else is, the dialog says so until it is closed and sends nothing more.
import { useEffect, useId, useRef, useState } from 'react'
import { checkAnswer, fieldErrors, inShort, lockLeft, outcomeOf, refusal } from '../../lib/netforms'
import { plural } from '../../lib/firewall'
import { invalidate } from '../../lib/invalidate'
import { netWatcherOf } from '../../lib/netwatch'
import { useAfterSignin } from '../../lib/pveSignin'
import { toast } from '../../lib/toasts'
import Dialog from '../Dialog'
import { SlotFooter } from '../FooterSlot'
import { SubmitButton, focusFirstProblem, focusProblem } from '../Gated'
import { Held } from '../fw/fields'
import { Notice, dash, mono } from '../fw/parts'
import { btnNeutral, btnPrimary, focusRing, hairline, muted } from '../ui'
import { Reasons, btnDanger, frame } from './parts'

const TYPING = 350 // ms without a key before the API is asked again
const READING = 15_000 // ms after "changed" until the new state counts as not read

/** The write was made, but Proxmox's lock on SDN could not be released: Overvisor tries again, and says so. */
export const sayLock = (out) => {
  const left = out?.error === 'locked' ? null : lockLeft(out) // `locked` says it in the dialog, with its command
  if (left) toast({ tone: 'warn', title: 'SDN is still locked', body: left.text })
}

/** The focus goes back to what opened a dialog that leaves the page, or to `fallback()` when that is gone. */
export function useReturn(fallback) {
  const opener = useRef(document.activeElement)
  const other = useRef(fallback)
  other.current = fallback
  useEffect(() => () => {
    requestAnimationFrame(() => { if (document.activeElement === document.body) (opener.current?.isConnected ? opener.current : other.current?.())?.focus() })
  }, [])
}

function Facts({ rows, name, staged }) {
  const cell = 'px-2.5 py-1.5 align-top [overflow-wrap:anywhere]'
  if (!rows.length && !name) return null
  return (
    <div className={frame}>
      <table className="w-full table-fixed text-left text-sm" data-testid="net-facts" aria-label="What changes">
        <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
          <tr><th scope="col" className={`${cell} w-[34%] font-medium`}>Value</th><th scope="col" className={`${cell} font-medium`}>{staged ? 'Staged now' : 'Now'}</th><th scope="col" className={`${cell} font-medium`}>After</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {name && <tr data-fact="name"><th scope="row" className={`${cell} font-normal`}>Name</th><td className={cell}>{dash}</td><td className={`${cell} ${mono}`}>{name}</td></tr>}
          {rows.map((r) => (
            <tr key={r.key} data-fact={r.key}>
              <th scope="row" className={`${cell} font-normal`}>{r.label}</th>
              <td className={`${cell} ${r.before ? mono : ''}`}>{r.before ?? dash}</td><td className={`${cell} ${r.after ? mono : ''}`}>{r.after ?? dash}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const VERB = { create: 'Stage', change: 'Stage', delete: 'Stage deletion' }
/**
 * @typedef {{ gone: string|null, form: any, missing: string|null, errors: Record<string, string>, name: string|null, body: any, check: any, before: any, after: any, at?: any }} Plan  the request behind the dialog
 * @typedef {object} Subject  what is changed
 * @property {'create'|'change'|'delete'} op
 * @property {string} type  of what is changed, for the tests
 * @property {string} scope  of the check: another one is another question
 * @property {any} title
 * @property {string} of  "The network of node4"
 * @property {string} look  "Look at the staged changes of node4."
 * @property {(name: string|null) => string} what  "vmbr1 on node4", for the notes
 * @property {string|null} two  what two people at once can lose; null: nothing
 * @property {any} changed  what `invalidate` gets
 * @property {string} back  the selector of what gets the focus when the opener is gone
 * @property {(source: any, edits: any) => Plan} plan
 * @property {(source: any) => string|undefined} digest
 * @property {(source: any) => boolean} staged  does something wait for it already?
 * @property {(before: any, after: any) => any[]} facts
 * @property {string[]} [fields]  the names of the fields, to find a wrong one in an answer
 * @property {(source: any, at: { form: any, set: (k: string, v: any) => void, errors: Record<string, string> }) => any} form
 * @property {(answer: any) => any} [more]  what else the answer says
 * @property {(body: any) => Promise<any>} ask
 * @property {(body: any, plan: any) => Promise<any>} send
 */
/** @param {{ subject: Subject, source: any, blocked: string|null, onClose: () => void }} p source: what the page has read last; blocked: why nothing can be changed now */
export default function WriteDialog({ subject: t, source: latest, blocked, onClose }) {
  const id = useId()
  const [edits, setEdits] = useState({})
  const [checked, setChecked] = useState(null) // { key, answer } or { key, error }
  const [failed, setFailed] = useState(null)   // { key, error }: what the write itself was refused with
  const [ended, setEnded] = useState(null)     // { kind: 'unknown'|'differs', n, error }: it was sent, and stays on the screen
  const [round, setRound] = useState(0)
  const [unread, setUnread] = useState(null)
  const [busy, setBusy] = useState(false)
  const form = useRef(null)
  const box = useRef(null)
  const live = useRef(true)
  const sending = useRef(false)
  useReturn(() => document.querySelector(t.back))
  useAfterSignin(failed?.error, () => setFailed(null)) // the same button sends it again

  const n = ended?.n ?? latest
  const plan = t.plan(n, edits)
  const [opened] = useState(t.digest(latest))
  const wrongHere = Object.keys(plan.errors).length > 0
  const key = !ended && plan.check && !plan.missing && !wrongHere ? JSON.stringify([t.scope, plan.check]) : null
  const mine = checked?.key === key ? checked : null
  const answer = mine?.answer ? checkAnswer(mine.answer) : null
  const error = failed?.key === key && key ? failed.error : mine?.error ?? null
  const waiting = !!key && !mine
  const wrong = error ? fieldErrors(error, t.fields) : {}
  const errors = { ...plan.errors, ...wrong }
  const atFields = Object.keys(wrong).length > 0 && Object.keys(wrong).every((k) => plan.form && Object.hasOwn(plan.form, k))
  const stale = error?.code === 'changed'
  const notRead = stale && unread === key

  useEffect(() => { live.current = true; return () => { live.current = false } }, [])
  useEffect(() => {
    const frame = requestAnimationFrame(() => (form.current?.querySelector('select, input') ?? document.getElementById(`${id}-cancel`))?.focus())
    return () => cancelAnimationFrame(frame)
  }, [id])
  useEffect(() => { if (ended) box.current?.focus() }, [ended])

  const asked = useRef(false)
  useEffect(() => {
    if (!key) return undefined
    let current = true
    const later = setTimeout(() => {
      asked.current = true
      t.ask(plan.check).then((a) => { if (current) setChecked({ key, answer: a }) }, (e) => { if (current) setChecked({ key, error: e }) })
    }, asked.current ? TYPING : 0)
    return () => { current = false; clearTimeout(later) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, round])
  // somebody else was faster: read the node again; its new digest changes `key`, and that asks again
  useEffect(() => {
    if (!stale) return undefined
    invalidate(t.changed)
    const wait = setTimeout(() => setUnread(key), READING)
    return () => { clearTimeout(wait); setUnread(null) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stale, key, t.scope])

  const chip = mine?.error && error === mine.error ? 'Not checked' : 'Refused'
  const danger = t.op === 'delete'
  const reason = busy ? null : plan.gone ? 'It cannot be changed now.' : blocked ?? (wrongHere ? 'Correct the marked values first.' : plan.missing ?? (stale ? (notRead ? 'The current values could not be read.' : 'Reading the current values…') : waiting ? 'Checking…'
    : atFields ? 'Correct the marked values first.' : !answer?.go || error ? inShort(error ? refusal(error) : answer?.refused ?? [], chip) : null))
  const warned = !ended && !reason ? answer?.warnings.length ?? 0 : 0 // said at the button too: the rows can be out of sight
  const no = !!(error || (answer && !answer.go))
  const set = (k, v) => { if (!busy) setEdits((was) => ({ ...was, [k]: v })) }
  const again = () => { document.getElementById(`${id}-submit`)?.focus(); if (stale) invalidate(t.changed); setChecked(null); setFailed(null); setUnread(null); setRound((r) => r + 1) }
  const what = t.what(plan.name)

  const submit = async (e) => {
    e.preventDefault()
    if (sending.current || ended) return
    if (reason) { focusFirstProblem({ root: form.current, fallback: box.current }); return }
    sending.current = true
    setBusy(true)
    setFailed(null)
    try {
      const out = await t.send(plan.body, plan)
      toast({ tone: 'ok', title: `Staged: ${what}`, body: 'Not applied.' })
      sayLock(out)
      if (live.current) onClose()
    } catch (err) {
      const kind = outcomeOf(err)
      sayLock(err.body)
      if (err.code === 'busy') netWatcherOf().look()
      if (live.current) { if (kind === 'no') setFailed({ key, error: err }); else setEnded({ kind, n, error: err }) }
      else toast({ tone: kind === 'no' ? 'error' : 'warn', title: `${{ no: 'Not staged', unknown: 'Not known whether it was staged', differs: 'Something else is staged' }[kind]}: ${what}`, body: refusal(err).map((r) => r.text).join(' ') })
    } finally {
      invalidate(t.changed)
      sending.current = false
      if (live.current) setBusy(false)
    }
  }

  const after = mine?.answer?.before && mine.answer.after ? t.facts(mine.answer.before, mine.answer.after) : t.facts(plan.before, plan.after)
  return (
    <Dialog open onClose={onClose} labelledBy={`${id}-title`} title={<span className="[overflow-wrap:anywhere]">{t.title}</span>}>
      <form id={`${id}-form`} ref={form} onSubmit={submit} noValidate className="space-y-3 text-sm" data-testid="net-dialog" data-op={t.op} data-type={t.type}>
        {plan.gone ? <Notice tone="warn" testid="net-gone" role="alert">{plan.gone}</Notice>
          : !ended && (stale || t.digest(n) !== opened) && <Notice tone="warn" testid="net-changed" role="status">{t.of} was changed in the meantime. {!stale ? 'The values below are the current ones, with your changes.' : notRead ? 'It could not be read again.' : 'It is being read again.'}</Notice>}
        {plan.form && (
          <fieldset disabled={!!ended} className="min-w-0 space-y-3">
            <Held.Provider value={busy}>{t.form(n, { form: plan.form, set, errors })}</Held.Provider>
          </fieldset>
        )}
        {!plan.gone && !plan.missing && !wrongHere && <Facts rows={after} name={t.op === 'create' ? mine?.answer?.name ?? plan.name : null} staged={t.staged(n)} />}
        {!ended && answer && t.more?.(mine.answer)}
        {/* with every field off it is what the keyboard scrolls the dialog with */}
        <div ref={box} tabIndex={ended ? 0 : -1} aria-live="polite" className="focus:outline-none" data-testid="net-verdict">
          {ended ? <Reasons refused={refusal(ended.error)} label={ended.kind === 'differs' ? 'Differs' : 'Not known'} tone={ended.kind === 'differs' ? 'bad' : 'unknown'} />
            : error ? !atFields && !stale && <Reasons refused={refusal(error)} label={chip} />
              : answer && <Reasons refused={answer.refused} warnings={answer.warnings} />}
        </div>
        {ended && <Notice tone="warn" role="alert" testid="net-ended">{ended.kind === 'differs' ? (ended.error.body?.differs?.length ? 'Something else is staged than was sent.' : 'It is not known whether exactly this is staged.') : 'It is not known whether this was staged. It is not sent again.'} {t.look}</Notice>}
        {t.two && <p className={`text-xs ${muted}`} data-testid="net-two">{t.two}</p>}
        <SlotFooter>
          {(no && !atFields && !ended && (!stale || notRead)) && <button type="button" className={`${btnNeutral} mr-auto`} onClick={again} data-testid="net-check-again">Check again</button>}
          {warned > 0 && <button type="button" id={`${id}-warned`} onClick={() => focusProblem(box.current)} data-testid="net-warned" className={`mr-auto rounded px-1 py-1.5 text-sm text-amber-900 underline underline-offset-2 dark:text-amber-200 ${focusRing}`}>{plural(warned, 'warning')}</button>}
          <button type="button" id={`${id}-cancel`} className={btnNeutral} onClick={onClose} data-testid="net-cancel">{ended ? 'Close' : 'Cancel'}</button>
          {!ended && (
            <SubmitButton id={`${id}-submit`} form={`${id}-form`} className={danger ? btnDanger : btnPrimary} busy={busy || waiting} reason={reason} aria-disabled={busy || reason ? true : undefined} reasonTone={no || wrongHere ? 'danger' : 'muted'} {...(warned ? { 'aria-describedby': `${id}-warned` } : {})}
              onBlocked={() => focusFirstProblem({ root: form.current, fallback: box.current })} testid="net-submit">{busy ? 'Staging…' : VERB[t.op]}</SubmitButton>
          )}
        </SlotFooter>
      </form>
    </Dialog>
  )
}
