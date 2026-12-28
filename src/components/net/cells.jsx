// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: what stands in the cells of the interface table, on the cards of a phone and in the panel. A value that the staged change touches is always two:
// the running one, and under it the staged one in amber with that word in front.
import { AFTER, CARRIED, carried, fieldText, isSet, linkStatus, sides, stagedStatus, unknownText, unknowns, viaText } from '../../lib/network'
import { Chip, Status, WithMenu, dash, mono } from '../fw/parts'
import { ease, focusRing, muted } from '../ui'

const AMBER = 'text-amber-800 dark:text-amber-300'
const WORDS = ['type', 'comment', 'autostart', 'vlan_aware']  // not names or numbers: they stay in Inter

/** Does the staged change alter this field of an interface that runs? */
const touched = (i, field) => i.staged === 'changed' && Object.hasOwn(sides(i, field), 'staged')
/** Is there something to say about this field? */
const speaks = (i, field) => { const s = sides(i, field); return isSet(s.now) || (Object.hasOwn(s, 'staged') && (Object.hasOwn(s, 'now') || isSet(s.staged))) }

/** A list has a line for each, but not behind a label: "part of vmbr0". */
function Text({ field, v, inline }) {
  const face = WORDS.includes(field) ? '' : mono
  if (Array.isArray(v) && v.length && !inline) return v.map((x) => <span key={x} className={`block break-words ${face}`}>{x}</span>)
  return <span className={isSet(v) && v !== 'unknown' ? `break-words ${face}` : muted}>{fieldText(field, v)}</span>
}

/** The value of a field. @param {{ i: any, field: string, label?: string }} p  label: said in front of it, where the column has another name */
export function Value({ i, field, label }) {
  const s = sides(i, field)
  const before = label && <span className={muted}>{label} </span>
  return (
    <span className="block" data-field={field}>
      {Object.hasOwn(s, 'now') && <span className="block" data-side="now">{before}<Text field={field} v={s.now} inline={!!label} /></span>}
      {Object.hasOwn(s, 'staged') && <span className={`block ${AMBER}`} data-side="staged">staged: {!Object.hasOwn(s, 'now') && label ? `${label} ` : ''}<span className={WORDS.includes(field) ? '' : mono}>{fieldText(field, s.staged)}</span></span>}
    </span>
  )
}

/** Several fields in one cell: those with something to say. */
const Fields = ({ i, fields }) => {
  const shown = fields.filter(([f]) => speaks(i, f))
  return shown.length ? shown.map(([f, label]) => <Value key={f} i={i} field={f} label={label} />) : dash
}

// ---- what it carries ----

const CARRY = {
  critical: 'bg-cobalt-tint font-semibold text-cobalt-deep ring-cobalt/40 dark:bg-cobalt-soft/15 dark:text-cobalt-pale dark:ring-cobalt-soft/50',
  other: 'bg-white font-medium text-slate-700 ring-slate-300 dark:bg-transparent dark:text-slate-300 dark:ring-white/20',
  staged: 'bg-amber-50 font-medium text-amber-900 ring-amber-600/30 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/30',
}
/** A chip for one kind of traffic. No icon of a state and no colour of one: it is a fact, neither good nor bad. */
export function CarryChip({ c }) {
  const items = [c.items.join(', '), c.more ? `+${c.more}` : ''].filter(Boolean).join(' ')
  const own = c.what === 'guests' && items  // "7 guests, 7 running" needs no name in front
  return (
    <span data-testid="net-carry" data-what={c.what} data-critical={c.critical} data-staged={c.staged}
      className={`inline-flex max-w-full items-center rounded-md px-1.5 py-0.5 text-xs ring-1 ring-inset ${c.staged ? CARRY.staged : c.critical ? CARRY.critical : CARRY.other}`}>
      <span className="min-w-0 break-words">{c.staged && 'staged: '}{!own && c.label}{!own && items && ' '}{items && <span className="font-normal">{items}</span>}</span>
    </span>
  )
}

/** "Unknown" and what about, with one look however many reasons there are: they stand in the panel, which it opens. */
function UnknownChip({ i, ctx, after }) {
  const text = unknownText(unknowns(i, after))
  return (
    <button type="button" className={`flex max-w-full ${open}`} data-testid={after ? 'net-unknown-staged' : 'net-unknown'} onClick={() => ctx.onOpen({ node: ctx.node.node, iface: i.iface })}
      aria-label={`${i.iface} on ${ctx.node.node}: ${after ? 'staged: ' : ''}${text}. Show why`}>
      {after ? <span className={`inline-flex items-center gap-1 max-w-full rounded-md px-1.5 py-0.5 text-xs ring-1 ring-inset ${CARRY.staged}`}>staged: {text}</span> : <Chip status={{ tone: 'unknown', label: text }} wrap />}
    </button>
  )
}

/** What is carried now in one flow: the uses, what is unknown, and from where. On a line of its own what only the staged change would bring. */
export function Carries({ i, ctx }) {
  const chips = carried(i)
  const [now, staged] = [chips.filter((c) => !c.staged), chips.filter((c) => c.staged)]
  const [lost, lostLater] = [unknowns(i).length > 0, unknowns(i, true).length > 0]
  if (!chips.length && !lost && !lostLater) return dash
  const from = [...new Set(i.carries.filter((c) => c.via.length && c.what !== 'unknown' && !c.after).map((c) => c.via[0]))]
  return (
    <div className="space-y-1">
      {(now.length > 0 || lost) && (
        <div className="flex flex-wrap items-center gap-1" data-testid="net-carries-now">
          {now.map((c) => <CarryChip key={c.key} c={c} />)}
          {lost && <UnknownChip i={i} ctx={ctx} />}
          {from.length > 0 && <span className={`min-w-0 break-words text-xs ${muted}`} data-testid="net-from">from <span className={mono}>{from.join(', ')}</span></span>}
        </div>
      )}
      {(staged.length > 0 || lostLater) && (
        <div className="flex flex-wrap gap-1" data-testid="net-carries-staged">
          {staged.map((c) => <CarryChip key={c.key} c={c} />)}
          {lostLater && <UnknownChip i={i} ctx={ctx} after />}
        </div>
      )}
    </div>
  )
}

/** Every chip of the API with how it is known, for the panel: what is so now, and apart from it what is only so once the staged change is applied. */
export function CarryList({ i, how }) {
  const now = i.carries.filter((c) => !c.after)
  const later = AFTER.map((a) => ({ ...a, list: i.carries.filter((c) => c.after && (c.by === 'sdn') === (a.by === 'sdn')) })).filter((a) => a.list.length)
  return (
    <>
      {now.length ? <CarryItems list={now} how={how} testid="net-carry-list" /> : <p className={`text-sm ${muted}`}>Nothing known.</p>}
      {later.map(({ by, title, list }) => (
        <section key={title} className="pt-2" aria-label={title}>
          <h4 className={`text-xs font-semibold ${AMBER}`}>{title}</h4>
          <CarryItems list={list} how={how} testid={`net-carry-list-${by ?? 'staged'}`} />
        </section>
      ))}
    </>
  )
}
function CarryItems({ list, how, testid }) {
  return (
    <ul className="divide-y divide-slate-100 text-sm dark:divide-white/[0.06]" data-testid={testid}>
      {list.map((c, k) => (
        <li key={k} className="py-1.5" data-what={c.what}>
          <span className="font-medium">{c.what === 'unknown' ? 'Unknown' : CARRIED[c.what] ?? c.what}</span> <span className="break-words">{c.detail}</span>
          <span className={`block text-xs ${c.after ? AMBER : muted}`}>{[how[c.how], viaText(c.via)].filter(Boolean).join(' · ')}</span>
        </li>
      ))}
    </ul>
  )
}

// ---- the columns ----

const open = `rounded text-left underline-offset-2 hover:underline ${ease} ${focusRing}`

/** @typedef {{ node: any, by: Map<string, any>, onOpen: (what: { node: string, iface?: string }) => void, menu?: (i: any) => any }} Ctx  menu: the row's menu, for somebody who may change the node */
/** The columns after the first one, for the table and for the cards. `empty`: there is nothing to say, so a card leaves it out. */
export const COLUMNS = [
  { head: 'Type', cell: (i) => <><span className="block whitespace-nowrap"><Value i={i} field="type" /></span>{speaks(i, 'bond') && <span className="text-xs"><Value i={i} field="bond" /></span>}</> },
  { head: 'State', cell: (i, { by }) => <><Status status={linkStatus(i, by)} />{touched(i, 'autostart') && <span className="mt-0.5 block text-xs"><Value i={i} field="autostart" label="starts with the node" /></span>}</> },
  { head: 'Address', empty: (i) => !['addresses', 'gateway', 'gateway6'].some((f) => speaks(i, f)), cell: (i) => <Fields i={i} fields={[['addresses'], ['gateway', 'gateway'], ['gateway6', 'gateway']]} /> },
  { head: 'Members', empty: (i) => !hasPorts(i) && !['members', 'on'].some((f) => speaks(i, f)),
    cell: (i) => <>{hasPorts(i) && !speaks(i, 'members') && <span className={`block ${muted}`}>none</span>}{(speaks(i, 'members') || speaks(i, 'on') || !hasPorts(i)) && <Fields i={i} fields={[['members'], ['on', 'part of']]} />}</> },
  { head: 'VLAN', empty: (i) => !['vlan', 'vlan_aware', 'vids'].some((f) => speaks(i, f)),
    cell: (i) => <Fields i={i} fields={[['vlan'], ['vlan_aware', 'aware'], ['vids', 'allowed']]} /> },
  { head: 'MTU', empty: (i) => !speaks(i, 'mtu'), cell: (i) => <Fields i={i} fields={[['mtu']]} /> },
  { head: 'Carries', cell: (i, ctx) => <Carries i={i} ctx={ctx} /> },
  { head: 'Staged', empty: (i) => !i.staged, cell: (i, ctx) => <Staged i={i} ctx={ctx} /> },
]
const hasPorts = (i) => ['bridge', 'bond', 'OVSBridge', 'OVSBond'].includes(i.type)

export function Staged({ i, ctx }) {
  const status = stagedStatus(i)
  if (!status) return dash
  return (
    <button type="button" className={open} data-testid="net-staged" aria-label={`${i.iface} on ${ctx.node.node}: ${status.label}. Show the staged change`} onClick={() => ctx.onOpen({ node: ctx.node.node })}>
      <Status status={status} wrap />
    </button>
  )
}

export function Name({ i, ctx }) {
  return (
    <WithMenu menu={ctx.menu?.(i)}>
      <button type="button" className={`font-mono font-medium ${open}`} data-testid="net-open" aria-label={`${i.iface} on ${ctx.node.node}: details`} onClick={() => ctx.onOpen({ node: ctx.node.node, iface: i.iface })}>{i.iface}</button>
      {speaks(i, 'comment') && <span className={`text-xs ${muted}`}><Value i={i} field="comment" /></span>}
    </WithMenu>
  )
}

/** The node's own state and its staged change, beside its name. */
export function PendingButton({ node, status, onOpen }) {
  return (
    <button type="button" className={open} data-testid="net-pending" aria-label={`${node}: ${status.label}. Show the staged change`} onClick={() => onOpen({ node })}><Chip status={status} /></button>
  )
}
