// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the one dialog behind every control of a guest's Firewall tab and of the cluster's part of the Network page (`site`: src/lib/fwsite.js). It asks overvisor-api what the change would do (`check`)
// and shows the answer as a table: what changes, whether the guest filters afterwards, and what refuses it, why and how to fix it. The
// button sends exactly the request that was checked. Nothing is sent before the check has passed. When it is not known whether a write was
// saved, the dialog says so until it is closed, and sends nothing more: the same request could make the change a second time.
import { useEffect, useId, useRef, useState } from 'react'
import { confirmMatches } from '../../lib/confirm'
import { backOf, closedChip, fieldErrors, fieldsShown, filtersAfter, outcomeUnknown, planOf, refusal, ruleOwner, rulesOf, staysClosed, valueLabel } from '../../lib/fwforms'
import { guestStatus, plural } from '../../lib/firewall'
import { DROPPED, UNTESTED, closedDoors, doorsAfter, recovery } from '../../lib/fwdoors'
import { writing } from '../../lib/fwunsure'
import { watcherOf } from '../../lib/fwwatch'
import { invalidate } from '../../lib/invalidate'
import { toast } from '../../lib/toasts'
import Dialog from '../Dialog'
import { SlotFooter } from '../FooterSlot'
import { SubmitButton, focusFirstProblem, focusProblem } from '../Gated'
import { btnNeutral, btnPrimary, focusRing, hairline, input, muted } from '../ui'
import { DoorsTable, Steps } from './Doors'
import { EntryForm, MoveForm, NamedForm, OptionsForm, PolicyForm, RuleForm } from './Forms'
import { Held } from './fields'
import { Chip, GuestLinks, Notice, Status, dash, mono } from './parts'

const FORMS = {
  options: OptionsForm, cluster_options: PolicyForm, group_add: NamedForm, group_edit: NamedForm, rule_add: RuleForm, rule_edit: RuleForm, rule_move: MoveForm, alias_add: NamedForm, alias_edit: NamedForm, ipset_add: NamedForm, ipset_edit: NamedForm,
  entry_add: EntryForm, entry_edit: EntryForm,
}
const TYPING = 350 // ms without a key before the API is asked again

// btnDanger of ConfirmDialog.jsx has white on rose-500 in the dark theme, 3.7:1: too little for text of this size. This one has rose-700 in both.
const btnDanger = `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-inset bg-rose-700 text-white ring-rose-700 hover:bg-rose-800 ${focusRing}`

const cell = 'px-2.5 py-1.5 align-top [overflow-wrap:anywhere]'
const box = 'w-full table-fixed text-left text-sm'
// On a phone a row of the facts is two lines, its label above "Now" and "After": a chip has no room in a third of 250 px. The roles are
// written out because a table that is laid out as a grid can lose them.
const long = '[overflow-wrap:anywhere]' // a name can have 64 characters and no place to break
const flat = 'max-sm:block'
const line = 'max-sm:grid max-sm:grid-cols-2'
const label = `${cell} w-[28%] font-normal max-sm:col-span-2 max-sm:w-auto max-sm:pb-0`
const frame = 'overflow-hidden rounded-xl ring-1 ring-slate-200 dark:ring-white/[0.08]'

/** Why no new connection comes in: a rule that takes everything before any other can let it in, or no rule that lets it in. `before`: none came in before either. */
function Closed({ inbound, before }) {
  const by = inbound.closed_by
  const left = inbound.unfiltered_nics ?? []
  return (
    <>
      <Chip wrap status={closedChip(inbound, before)} />
      {left.length > 0 && <span className="mt-0.5 block text-xs" data-testid="fw-not-filtered">Not filtered: <span className={mono}>{left.join(', ')}</span></span>}
      {by && <span className="mt-0.5 block text-xs" data-testid="fw-closed-by">Closed by rule <span className={mono}>{by.pos}</span>{by.group && <> (security group <span className={mono}>{by.group}</span>)</>} of the list after the change</span>}
      <span className="mt-0.5 block text-xs">Policy in <span className={mono}>{inbound.policy_in ?? 'unknown'}</span>, <span className={mono}>{inbound.accept_rules.length}</span> ACCEPT rules that open</span>
    </>
  )
}

/** What a check says of a guest: does it filter, now and afterwards, and does it accept anything new. */
function GuestFacts({ plan, answer, d, vm, closed, before, sent, open }) {
  const now = guestStatus({ ...d, vmid: vm.vmid, node: vm.node, status: vm.status }, { clusterEnabled: d.cluster_enabled, errors: d.errors ?? [], nameOf: () => vm.name })
  return (
    <>
      {!sent && plan.changes.length > 0 && (
        <tr role="row" className={line} data-fact="filters">
          <th role="rowheader" scope="row" className={label}>Really filtering</th>
          <td role="cell" className={cell}><Status wrap status={now} /></td>
          <td role="cell" className={cell} aria-live="polite">{answer ? <Status wrap status={filtersAfter(answer.inbound_after, d, vm)} /> : open}</td>
        </tr>
      )}
      {(closed || before) && (
        <tr role="row" className={line} data-fact="closed">
          <th role="rowheader" scope="row" className={label}>New connections in</th>
          <td role="cell" colSpan={2} className={`${cell} max-sm:col-span-2`}><Closed inbound={answer.inbound_after} before={before} /></td>
        </tr>
      )}
    </>
  )
}

/** What is not open after a change, in few lines, or that everything is. @param {{ rows: import('../../lib/fwdoors').Door[] }} p */
const Doors = ({ rows }) => {
  const shut = closedDoors(rows)
  if (!shut.length) return <Chip wrap status={{ tone: 'good', label: `Open on ${plural(new Set(rows.map((r) => r.node)).size, 'node')}` }} />
  return shut.map((s) => <span key={s.key} className="mb-0.5 block"><Chip wrap status={{ tone: s.tone, label: s.chip }} /> {s.label}: <span className={mono}>{s.nodes.join(', ')}</span></span>)
}

/** What a check says of the cluster: of an object the guests that use it, and those whose firewall lets no new connection in afterwards (`filters`: is the cluster's firewall on);
 * of what reaches the nodes the doors, and what nobody tries afterwards; of the firewall as a whole the guests that start to filter with it. */
function ClusterFacts({ plan, answer, sent, open, filters, starts }) {
  const row = (fact, name, content, live) => (
    <tr role="row" className={line} data-fact={fact}>
      <th role="rowheader" scope="row" className={label}>{name}</th>
      <td role="cell" colSpan={2} aria-live={live} className={`${cell} max-sm:col-span-2`}>{content}</td>
    </tr>
  )
  if (sent || !plan.changes.length) return null
  const doors = answer?.doors && row('doors', 'Access to nodes', <Doors rows={answer.doors} />)
  // while the cluster's firewall is off before and after, no node loads the change, so nothing is checked and nothing taken back
  const untested = filters === false && plan.op !== 'enable' ? row('untested', 'Checked afterwards', 'Nothing: the cluster\'s firewall is off, so no node loads this now') : row('untested', 'Not tested afterwards', UNTESTED)
  if (plan.op === 'enable') {
    const who = answer ?? starts // after a refusal what the page has read before; what comes after turning it on is not said then
    if (!plan.body.enable) return row('filters', 'Afterwards', 'No node and no guest filters any more')
    return (
      <>
        {row('starts', 'Start to filter', !who ? open : who.guests.length ? <>{plural(who.guests.length, 'guest')}: <GuestLinks guests={who.guests} /></> : 'No guest', 'polite')}
        {who?.closes.length > 0 && row('closed', 'New connections in', <><Chip wrap status={{ tone: 'warn', label: `None allowed any more: ${plural(who.closes.length, 'guest')}` }} /><span className="mt-0.5 block"><GuestLinks guests={who.closes} all /></span></>)}
        {!starts && (
          <>
            {row('once', 'On every node at once', 'All nodes switch at the same time: new connections that no rule allows are dropped, and connection tracking starts')}
            {row('dropped', 'Dropped on every node unless a rule allows it', <><span>Everything else that comes in. Overvisor cannot see, for example:</span><ul className="mt-0.5 list-disc space-y-0.5 pl-4">{DROPPED.map((x) => <li key={x}>{x}</li>)}</ul></>)}
            {untested}
          </>
        )}
      </>
    )
  }
  if (plan.op.startsWith('cluster_')) return <>{doors || row('doors', 'Access to nodes', open, 'polite')}{untested}</>
  return (
    <>
      {row('guests', 'Used by', !answer ? open : answer.guests.length ? <>{plural(answer.guests.length, 'guest')}: <GuestLinks guests={answer.guests} /></> : 'No guest', 'polite')}
      {answer?.closes.length > 0 && row('closed', 'New connections in', <><Chip wrap status={{ tone: 'warn', label: `${filters ? 'None allowed any more' : 'None would be allowed any more once it filters'}: ${plural(answer.closes.length, 'guest')}` }} /><span className="mt-0.5 block"><GuestLinks guests={answer.closes} /></span></>)}
      {doors}{doors && untested}
    </>
  )
}

/** `closed`: the guest accepts nothing after the change; `before`: nor before it. `sent`: the request of a write whose outcome is not known; nothing is said about now or afterwards. */
function Facts({ plan, answer, waiting, d, vm, closed, before, sent, filters, starts }) {
  if (!plan.changes.length && !plan.what.length) return null
  const open = <span className={muted}>{waiting ? 'Checking…' : 'Not checked'}</span>
  return (
    <div className={frame}>
      <table role="table" className={`${box} ${flat}`} data-testid="fw-facts" aria-label="What changes">
        <thead role="rowgroup" className={`${flat} border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
          <tr role="row" className={line}>
            <th role="columnheader" scope="col" className={`${cell} w-[28%] font-medium max-sm:col-span-2 max-sm:w-auto max-sm:pb-0`}>Value</th>
            <th role="columnheader" scope="col" className={`${cell} font-medium`}>{sent ? 'Before' : 'Now'}</th><th role="columnheader" scope="col" className={`${cell} font-medium`}>{sent ? 'Sent' : 'After'}</th>
          </tr>
        </thead>
        <tbody role="rowgroup" className={`${flat} divide-y divide-slate-100 dark:divide-white/[0.06]`}>
          {plan.what.map(([name, value]) => (
            <tr role="row" className={line} key={name} data-testid="fw-what">
              <th role="rowheader" scope="row" className={label}>{name}</th>
              <td role="cell" colSpan={2} className={`${cell} max-sm:col-span-2 ${mono}`}>{value}</td>
            </tr>
          ))}
          {plan.changes.map((c) => (
            <tr role="row" className={line} key={c.key} data-fact={c.key}>
              <th role="rowheader" scope="row" className={label}>{c.label}</th>
              <td role="cell" className={`${cell} ${c.before ? mono : ''}`}>{c.before ?? dash}</td>
              <td role="cell" className={`${cell} ${c.after ? mono : ''}`}>{c.after ?? dash}</td>
            </tr>
          ))}
          {vm ? <GuestFacts plan={plan} answer={answer} d={d} vm={vm} closed={closed} before={before} sent={sent} open={open} /> : <ClusterFacts plan={plan} answer={answer} sent={sent} open={open} filters={filters} starts={starts} />}
        </tbody>
      </table>
    </div>
  )
}

/** Why nothing was changed, or (`unknown`) why that is not known. `values`: errors of values that have no field on the screen. */
function Refused({ no, values = [], unknown = false, at }) {
  const head = `${cell} w-[6.5rem] font-normal`
  return (
    // a stop for Tab: a long refusal makes the dialog scroll, and one without fields has nothing else in it for the keyboard
    <div ref={at} tabIndex={0} className={`${frame} ${focusRing}`} role="alert" data-testid="fw-refusal">
      <table className={box} aria-label={unknown ? 'Not known whether it was saved' : 'Refused'}>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          <tr><th scope="row" className={head}>{unknown ? 'Saved' : 'Refused by'}</th><td className={cell}><Chip wrap status={unknown ? { tone: 'unknown', label: `Not known: ${no.check}` } : { tone: 'bad', label: no.check }} /></td></tr>
          <tr><th scope="row" className={head}>Why</th><td className={cell} data-testid="fw-refusal-why">{no.doors ? <span className="mb-1 block"><Doors rows={no.doors} /></span> : null}{values.length ? values.map(([k, t]) => <span key={k} className="block"><span className="font-medium">{valueLabel(k)}</span>: {t}</span>) : no.why}</td></tr>
          {no.fix && <tr><th scope="row" className={head}>Fix</th><td className={cell} data-testid="fw-refusal-fix">{no.fix}</td></tr>}
        </tbody>
      </table>
    </div>
  )
}

/**
 * @param {{ target: import('../../lib/fwforms').Target, d: any, site: import('../../lib/fwsite').Site, readOnly?: { reason: string, fix: string|null }[], saving?: number, clusterEnabled?: boolean, view?: any, addButton?: string, onClose: () => void }} p
 *   d: the firewall as last read; it may change while the dialog is open. readOnly: why it cannot be changed now (blockedBy), [] when it can
 *   saving: how many changes of the same firewall are under way, this dialog's own too
 *   clusterEnabled: is the cluster's firewall on now, as the page says; only the cluster's own objects need it, a guest's answer says it itself
 *   view: how the check after the last change goes (viewOf), null: nothing to say
 *   addButton: the id of the button that takes the focus when the row the dialog was opened from is gone
 */
export default function ChangeDialog({ target, d: latest, site, readOnly = [], saving = 0, clusterEnabled, view = null, addButton, onClose }) {
  const id = useId()
  const [edits, setEdits] = useState({})
  const [checked, setChecked] = useState(null)  // { key, answer } or { key, error }
  const [failed, setFailed] = useState(null)    // { key, error }: what the write itself was refused with
  const [round, setRound] = useState(0)
  const [lost, setLost] = useState(null)        // { plan, d, error }: a write whose outcome is not known. It stays until the dialog is closed
  const [unread, setUnread] = useState(null)    // the key whose new state did not come
  const [name, setName] = useState({ key: null, text: '' }) // what was typed, and for which request
  const [busy, setBusy] = useState(false)
  const form = useRef(null)
  const nameField = useRef(null)
  const refusalBox = useRef(null)
  const live = useRef(true)
  const sending = useRef(false)
  const unseen = useRef(null) // what a dialog that goes by itself (the guest moved to another node) has to leave behind

  const d = lost?.d ?? latest
  const plan = lost?.plan ?? planOf(target, d, edits)
  const [opened] = useState(plan.digest)
  const Form = FORMS[target.op]
  const ready = !lost && !plan.gone && !plan.missing
  const body = { digest: plan.digest, ...plan.body }
  // what is asked about: a change of anything in it makes every earlier answer worthless
  const key = ready ? JSON.stringify([...site.id, plan.op, plan.at, body]) : null
  const answer = checked?.key === key ? checked.answer ?? null : null
  const error = failed?.key === key ? failed.error : checked?.key === key ? checked.error ?? null : null
  const blocked = checked?.key === key && !!checked.error
  // the refusal of the last press stays until the next one, also when the request has changed since; an error of a value and `changed` are about the old one
  const kept = failed && failed.key !== key && !['invalid', 'changed'].includes(failed.error.code) ? failed.error : null
  const waiting = !!key && checked?.key !== key
  const typed = name.key === key ? name.text : ''

  // The dialog leaves the page with its content, so that the browser does not give the focus back by itself: the control that opened it gets it.
  const opener = useRef(document.activeElement)
  useEffect(() => {
    live.current = true
    return () => {
      live.current = false
      if (unseen.current) toast(unseen.current)
      requestAnimationFrame(() => { if (document.activeElement === document.body && opener.current?.isConnected) opener.current.focus() })
    }
  }, [])
  // after the dialog is open: the first field, or without one the Cancel button; never the button that changes something
  useEffect(() => {
    const t = requestAnimationFrame(() => (form.current?.querySelector('select, input') ?? document.getElementById(`${id}-cancel`))?.focus())
    return () => cancelAnimationFrame(t)
  }, [id])
  // the button is gone then, and the focus goes to what took its place: not to Close, which a held Enter would press
  useEffect(() => { if (lost) refusalBox.current?.focus() }, [lost])

  const asked = useRef(false)
  useEffect(() => {
    if (!key) return undefined
    let mine = true
    const t = setTimeout(() => {
      asked.current = true
      site.check(plan.op, plan.at, body).then(
        (a) => { if (mine) setChecked({ key, answer: a }) }, (e) => { if (mine) setChecked({ key, error: e }) })
    }, asked.current ? TYPING : 0)
    return () => { mine = false; clearTimeout(t) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, round])

  // 409 changed: read again, once. The new digest changes `key`, and that asks again, with the person's edits on the new values.
  const stale = error?.code === 'changed'
  useEffect(() => {
    if (!stale) return undefined
    invalidate(site.about)
    const t = setTimeout(() => setUnread(key), site.reading) // the API has dropped its copy, so one read is enough
    return () => { clearTimeout(t); setUnread(null) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stale, key])
  const notRead = stale && unread === key

  const changed = stale || plan.digest !== opened
  const needs = answer?.confirm_needed ? plan.ownName ?? site.typed(plan) : null
  const closed = !!needs && !plan.ownName
  const stays = !!site.vm && !!answer && !lost && /^(options|rule_)/.test(plan.op) && staysClosed(answer)
  const noChange = readOnly.length > 0 && !lost
  const danger = plan.danger || closed
  const errors = error?.code === 'invalid' ? fieldErrors(error.body?.errors, plan.form) : {}
  const shown = Form ? fieldsShown(target.op, plan.form, ruleOwner(target)) : []
  const others = Object.entries(errors).filter(([k]) => !shown.includes(k))
  const wrong = Object.keys(errors).length > 0
  const marked = Object.keys(errors).some((k) => shown.includes(k))
  const atFields = wrong && !others.length
  const turnsOn = plan.op === 'enable' && plan.body?.enable === true
  // turning it off is the way out: it waits for no other change, and a second one does nothing
  const turnsOff = plan.op === 'enable' && plan.body?.enable === false
  const reason = busy ? null : plan.gone ? 'What this is about is not there any more.' : noChange ? 'Read only: see the reason above.' : saving && !turnsOff ? `Another change of ${site.one} is being saved.` : stale ? (notRead ? 'The current values could not be read.' : 'Reading the current values…')
    : plan.missing ? plan.missing.text : waiting ? 'Checking…' : blocked ? (marked ? 'Correct the marked values first.' : 'Refused: see the reason above.')
      : needs && !confirmMatches(typed, needs) ? <span className={long}>Type {needs} above to confirm.</span> : null
  const again = (blocked && !atFields && !stale) || notRead

  const set = (k, v) => !busy && setEdits((was) => ({ ...was, [k]: v }))
  // the firewall as a whole: every door as it would be, of the answer or of the refusal to this very request
  // never the page's own table, which can be hours old
  const wouldBe = turnsOn && !lost ? answer?.doors ?? (error?.body?.doors ? doorsAfter(d.doors?.on ?? null, error.body.doors) : null) : null
  const reaches = /^(cluster_|enable$)/.test(plan.op ?? '') || !!answer?.doors
  const showProblem = () => {
    if (needs && !blocked && nameField.current) focusProblem(nameField.current)
    else if (!atFields && refusalBox.current) focusProblem(refusalBox.current)
    else focusFirstProblem({ root: form.current, fallback: form.current?.querySelector('select, input') ?? document.getElementById(`${id}-cancel`) })
  }
  const checkAgain = () => {
    document.getElementById(`${id}-submit`)?.focus() // the button that was pressed goes
    setChecked(null); setFailed(null); setName({ key: null, text: '' }); setRound((r) => r + 1)
  }
  const close = () => { unseen.current = null; onClose() }
  const submit = async (e) => {
    e.preventDefault()
    if (sending.current || lost) return
    if (reason) { showProblem(); return }
    sending.current = true
    setBusy(true)
    setFailed(null)
    const ended = writing(site.key)
    // what reaches the nodes can cut this page off as well: from here on it is known what to say then
    const told = reaches ? watcherOf().sending({ op: plan.op, what: plan.did, back: backOf(plan) }) : () => {}
    try {
      const out = await site.change(plan.op, plan.at, needs ? { ...body, confirm: typed } : body)
      ended()
      told({ watch: out.watch })
      // the cluster's answer never has the page's data: the page asks for it, and says so when it does not come
      if (out.firewall || site.whose === 'cluster') toast({ tone: 'ok', title: `Saved: ${plan.did}, ${site.name}` })
      else toast({ tone: 'warn', title: `Saved: ${plan.did}, ${site.name}`, body: 'The firewall could not be read again: what the page shows may be older.' })
      // the row the dialog was opened from goes with a deletion, and with a new name
      if (plan.danger || body.rename) opener.current = document.getElementById(addButton)
      invalidate(site.about)
      if (live.current) onClose()
    } catch (err) {
      const unknown = outcomeUnknown(err)
      const word = { tone: unknown ? 'warn' : 'error', title: `${unknown ? 'Not known whether it was saved' : 'Not saved'}: ${plan.did}, ${site.name}`, body: refusal(err, false, site.whose).why }
      ended(unknown ? word.title : null) // before the page reads again
      told({ unknown })
      invalidate(site.about)
      if (!live.current) { toast(word); return }
      if (unknown) { unseen.current = word; setLost({ plan, d, error: err }) }
      // the cluster has changed since the check, so that the name is needed now: the facts of the refusal say why, and the field appears
      else if (err.code === 'confirm_needed' && !needs) setChecked({ key, answer: site.unasked(err, answer) })
      else setFailed({ key, error: err })
    } finally {
      sending.current = false
      if (live.current) setBusy(false)
    }
  }
  const shut = turnsOn ? null : (lost ? null : error ?? kept)?.body?.doors // turning it on has the whole table
  const said = { ...refusal(lost?.error ?? error ?? kept, !lost && blocked, site.whose), doors: shut?.length ? shut : null }
  const refused = lost ? <Refused no={said} unknown at={refusalBox} />
    : error && !atFields ? <Refused no={notRead ? { ...said, fix: 'Check again. If it stays, reload the page.' } : said} values={others} at={refusalBox} />
      : noChange ? <Refused no={{ check: 'Read only', why: readOnly.map((r) => r.reason).join(' '), fix: readOnly.map((r) => r.fix).filter(Boolean).join(' ') }} at={refusalBox} />
        : kept && <Refused no={said} at={refusalBox} />
  // whose it is, after what is done and never taken for the name of an alias or a set
  const title = <span className={long}>{site.title(plan, target)}</span>
  return (
    <Dialog open onClose={close} title={title} labelledBy={`${id}-title`} wide={turnsOn || /^(cluster_)?rule_add$/.test(plan.op) || target.op === 'rule_edit'}>
      <form id={`${id}-form`} ref={form} onSubmit={submit} noValidate className="space-y-3 text-sm" data-testid="fw-dialog" data-op={target.op}>
        {plan.gone ? <Notice tone="warn" testid="fw-gone" role="alert"><span className={long}>{plan.gone}</span></Notice>
          : !lost && changed && <Notice tone="warn" testid="fw-changed" role="status">{site.its} firewall was changed in the meantime. {!stale ? 'The values below are the current ones, with your changes.' : notRead ? 'It could not be read again.' : 'It is being read again.'}</Notice>}
        {Form && !plan.gone && (
          <fieldset disabled={!!lost} className="min-w-0 space-y-3">
            <Held.Provider value={busy}>
              <Form form={plan.form} set={set} errors={errors} d={d} site={site} owner={ruleOwner(target)} at={plan.at} rules={rulesOf(target, d)} icmpType={target.op === 'rule_edit' ? rulesOf(target, d)[plan.at.pos].icmp_type : null} />
            </Held.Provider>
          </fieldset>
        )}
        <Facts plan={plan} answer={answer} waiting={waiting} d={d} vm={site.vm} closed={closed} before={stays} sent={!!lost} filters={clusterEnabled} starts={error?.body?.doors ? d.doors?.starts : null} />
        {turnsOn && refused /* above the table: on a phone its reason would be out of sight below it */}
        {turnsOn && !lost && (wouldBe || waiting) && (
          <div className="space-y-1.5">
            <h3 className="font-semibold">Access to nodes with the firewall on</h3>
            {wouldBe ? <DoorsTable rows={wouldBe} label="Access to nodes with the firewall on" testid="fw-doors-after" by /> : <p role="status" className={muted} data-testid="fw-doors-checking">Checking…</p>}
          </div>
        )}
        {turnsOn && !error && !view?.silent && <div className="space-y-1.5"><h3 className="font-semibold">If nobody reaches the nodes afterwards</h3><Steps steps={recovery('enable')} /></div>}
        {view?.silent && (busy || lost) && <Notice tone="warn" testid="fw-dialog-silent" role="status"><p className="mb-1.5 font-medium">{view.status.label}. {view.status.why.join(' ')}</p><Steps steps={view.steps} /></Notice>}
        {!turnsOn && refused}
        {needs && !lost && (
          <label className="block space-y-1">
            <span className={long}>Type <span className={`rounded bg-slate-100 px-1 font-semibold dark:bg-raised ${mono}`}>{needs}</span> to confirm</span>
            <input ref={nameField} readOnly={busy} value={typed} onChange={(e) => setName({ key, text: e.target.value })} autoComplete="off" spellCheck={false} data-testid="fw-confirm" className={`block w-full font-mono ${input}`} />
          </label>
        )}
        <SlotFooter>
          {again && !noChange && <button type="button" className={`${btnNeutral} mr-auto`} onClick={checkAgain} data-testid="fw-check-again">Check again</button>}
          <button type="button" id={`${id}-cancel`} className={btnNeutral} onClick={close} data-testid="fw-cancel">{lost ? 'Close' : 'Cancel'}</button>
          {/* aria-disabled and not disabled while it saves: a disabled button loses the keyboard's place */}
          {!lost && (
            <SubmitButton id={`${id}-submit`} form={`${id}-form`} className={danger ? btnDanger : btnPrimary} busy={busy || waiting} reason={reason} aria-disabled={busy || reason ? true : undefined}
              reasonTone={blocked ? 'danger' : 'muted'} onBlocked={showProblem} testid="fw-submit">
              {busy ? 'Saving…' : plan.submit}
            </SubmitButton>
          )}
        </SlotFooter>
      </form>
    </Dialog>
  )
}
