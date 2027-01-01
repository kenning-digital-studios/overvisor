// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the buttons and row menus of the firewall tables, the same for a guest's own tab and for the cluster's objects on the Network page. When nothing can be
// changed they are off and named by the element that says why: one row for all of them, or the chip of the one object.
import { MoreHorizontal, Plus } from 'lucide-react'
import { ReasonButton } from '../Gated'
import Menu from '../Menu'
import { btnNeutral, card } from '../ui'
import { Chip } from './parts'

export const BLOCKED = 'fw-blocked'
export const CLUSTER_BLOCKED = 'fw-cluster-blocked'
export const RESERVED = 'Reserved by Proxmox'
/** The button that takes the focus when the row a dialog was opened from is gone. @param {import('../../lib/fwforms').Target} t */
export const addButton = (t) => (t.op.startsWith('group_') ? 'fw-add-group' : t.op.startsWith('rule_') ? (t.cluster ? 'fw-add-cluster-rule' : t.group ? `fw-add-rule-${t.group}` : 'fw-add-rule') : t.op.startsWith('alias_') ? 'fw-add-alias' : 'fw-add-ipset')

/** Why nothing can be changed here: one row, every reason with its fix. */
export function Blocked({ reasons, id = BLOCKED }) {
  return (
    <div id={id} data-testid={id} className={`flex flex-wrap items-start gap-x-3 gap-y-1.5 px-4 py-2.5 text-sm ${card}`}>
      <Chip status={{ tone: 'none', label: 'Read only' }} />
      <div className="min-w-0 flex-1 basis-64 space-y-1">
        {reasons.map((r) => <p key={r.reason}>{r.reason}{r.fix && <span className="block"><span className="font-medium">Fix:</span> {r.fix}</span>}</p>)}
      </div>
    </div>
  )
}

/**
 * @param {{ off: string|null, open: (t: any) => () => void }} p off: the id of the element that says why nothing can be changed, null when it can; open: opens the dialog for a target.
 * why: what the controls say themselves then, a right that is missing. `at` of a single control: the same for one object only.
 */
export function controls({ off, open, why = 'Read only' }) {
  /** `part`: the list the button adds to; null when it could not be read. */
  const button = (label, t, { id, testid = id, part = true, add = true, at = null }) => (
    <ReasonButton id={id} className={btnNeutral} testid={testid} onClick={open(t)} reason={off || at ? why : part ? null : 'The list could not be read.'} reasonAt={off ?? at}>
      {add && <Plus aria-hidden="true" className="h-4 w-4" />}{label}
    </ReasonButton>
  )
  const menu = (label, entries, at = null) => (off || at
    ? <ReasonButton label={label} testid="fw-menu" reason={why} reasonAt={off ?? at} className="inline-flex h-7 w-7 items-center justify-center rounded-md text-slate-600 dark:text-slate-300"><MoreHorizontal aria-hidden="true" className="h-4 w-4" /></ReasonButton>
    : <Menu label={label} iconOnly entries={entries} testid="fw-menu" width="w-52" />)
  /** rules: the list the rule is in; t: { group } for a rule of a security group, { cluster } for one of the cluster; fixed: why this one cannot be edited or turned on and off. */
  const ruleMenu = (r, i, { rules, t = {}, label = `Rule ${r.pos}: actions`, edit = null, fixed = null, at = null }) => {
    const target = { ...t, pos: i }
    return menu(label, [
      { id: 'edit', label: 'Edit…', testid: 'fw-do-edit', onSelect: open({ op: 'rule_edit', ...target }), reason: fixed ?? edit },
      { id: 'up', label: 'Move up…', testid: 'fw-do-up', onSelect: open({ op: 'rule_move', up: true, ...target }), reason: i === 0 ? 'It is the first' : null },
      { id: 'down', label: 'Move down…', testid: 'fw-do-down', onSelect: open({ op: 'rule_move', ...target }), reason: i === rules.length - 1 ? 'It is the last' : null },
      { id: 'toggle', label: r.enable ? 'Turn off…' : 'Turn on…', testid: 'fw-do-toggle', onSelect: open({ op: 'rule_toggle', ...target }), reason: fixed },
      { separator: true },
      { id: 'delete', label: 'Delete…', testid: 'fw-do-delete', danger: true, onSelect: open({ op: 'rule_delete', ...target }) },
    ], at)
  }
  /** The entries of the menu of a group, an alias, an IP set or an entry. reason: why it cannot be deleted; fixed: why it cannot be edited. */
  const edit = (op, t, { more = [], reason = null, fixed = null } = {}) => [
    { id: 'edit', label: 'Edit…', testid: 'fw-do-edit', reason: fixed, onSelect: open({ op: `${op}_edit`, ...t }) }, ...more, { separator: true },
    { id: 'delete', label: 'Delete…', testid: 'fw-do-delete', danger: true, reason, onSelect: open({ op: `${op}_delete`, ...t }) },
  ]
  /** "Add entry…" in the menu of an IP set. */
  const addEntry = (s, reason) => ({ id: 'add', label: 'Add entry…', testid: 'fw-do-add-entry', onSelect: open({ op: 'entry_add', name: s.name }), reason: reason || (s.entries ? null : 'Its entries could not be read') })
  return { button, menu, ruleMenu, edit, addEntry }
}
