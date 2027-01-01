// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: what the dialogs of a guest's Firewall tab (phase 2), of the cluster's security groups, aliases and IP sets (phase 3) and of its own rules, `policy_in` and
// firewall as a whole (phase 4) show and send.
// Pure: `planOf` turns what the person clicked (a target), the firewall as it was last read and what the person typed so far into the request,
// the changes before and after, and what still stands in the way. overvisor-api checks every value (POST …/firewall/check); nothing of that is
// decided here a second time.
//
// Only what the person changed is kept (`edits`), never the whole form. So when the firewall changes while a dialog is open, the rest of
// the form follows the new values, and nobody undoes somebody else's change without seeing it.
import { TYPES, guestRuleStatus, notOn, option } from './firewall'
import { doorName } from './fwdoors'

export const ACTIONS = ['ACCEPT', 'DROP', 'REJECT']
export const PROTOCOLS = ['tcp', 'udp', 'icmp', 'ipv6-icmp', 'sctp', 'gre', 'esp', 'ah', 'igmp']
export const WITH_PORTS = ['tcp', 'udp', 'sctp']
export const LOG_LEVELS = ['nolog', 'emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
export const POLICY = ['ACCEPT', 'REJECT', 'DROP']
/** The options that can be changed here, in the order of the table. Log levels and the IP filter are shown and not changed. */
export const OPTIONS = [
  ['enable', 'Firewall'], ['policy_in', 'Policy in', POLICY], ['policy_out', 'Policy out', POLICY], ['dhcp', 'Allow DHCP'],
  ['macfilter', 'MAC filter'], ['ndp', 'Allow NDP'], ['radv', 'Allow router advertisement'],
].map(([key, label, values]) => ({ key, label, values: values ?? null }))
/** Proxmox's defaults that are known (the API's, app/fwstate.py). */
const KNOWN_DEFAULT = { enable: 'Off', policy_in: 'DROP', policy_out: 'ACCEPT' }
/** What the form calls Proxmox's default of an option. @param {string} key */
export const defaultText = (key) => (KNOWN_DEFAULT[key] ? `Proxmox's default (${KNOWN_DEFAULT[key]})` : 'Proxmox\'s default')
/** The NIC whose addresses an IP set limits, by its name: `ipfilter-net0`. Proxmox reads such a set as a filter; the API changes nothing of it but its comment. */
export const reservedNic = (name) => /^ipfilter-(net[0-9]+)$/i.exec(name ?? '')?.[1].toLowerCase() ?? null
/** The IP sets of that kind that name this alias, bare or as `guest/…` (the cluster's: `dc/…`): the API then changes nothing of it but its comment.
 * @param {any[]|null} sets @param {string} name @param {'guest'|'dc'} [scope] */
export const reservedBy = (sets, name, scope = 'guest') => (sets ?? []).filter((s) => reservedNic(s.name) && s.entries?.some((e) => [name, `${scope}/${name}`].some((x) => x.toLowerCase() === e.cidr?.toLowerCase())))
  .map((s) => s.name).sort()
const RULE_LABELS = {
  type: 'Type', enable: 'On', action: 'Action', macro: 'Macro', proto: 'Protocol', source: 'Source', sport: 'Source port', dest: 'Destination', dport: 'Dest. port',
  iface: 'Interface', log: 'Log', comment: 'Comment',
}
const RULE_KEYS = Object.keys(RULE_LABELS)

const trimmed = (v) => String(v ?? '').trim() || null
const yes = (v) => (v == null ? 'Unknown' : v ? 'Yes' : 'No')

/** The digest of a list as the person saw it: Proxmox puts it on every row, and an empty list has none. */
export const listDigest = (rows) => rows?.[0]?.digest ?? null

/** One rule in one line, with everything that tells it from another: "In ACCEPT HTTPS from +dc/management, net0, off, comment: Web". */
export function ruleText(r) {
  const port = (v) => (v ? ` port ${v}` : '')
  const parts = [`${TYPES[r.type] ?? r.type ?? 'Unknown'} ${r.action ?? ''}`.trim(), r.macro, r.proto, r.icmp_type && `type ${r.icmp_type}`].filter(Boolean).join(' ')
  const from = r.source || r.sport ? ` from ${r.source ?? 'anywhere'}${port(r.sport)}` : ''
  const to = r.dest || r.dport ? ` to ${r.dest ?? 'anywhere'}${port(r.dport)}` : ''
  const on = r.enable === true ? '' : r.enable === false ? ', off' : ', not known whether it is on'
  return `${parts}${from}${to}${r.iface ? `, ${r.iface}` : ''}${on}${r.comment ? `, comment: ${r.comment}` : ''}`
}

const same = (a, b) => [...RULE_KEYS, 'icmp_type'].every((k) => (a[k] ?? null) === (b[k] ?? null))
/**
 * Where the rule a dialog was opened for is now; null when that cannot be told. Rules have a position and no name, so after a change by
 * somebody else the same number can be another rule. Of several equal rules one that is gone cannot be told from the others.
 * @param {any[]} was the list when the dialog was opened @param {number} pos @param {any[]} now
 */
export function relocate(was, pos, now) {
  const hits = now.flatMap((r, i) => (same(r, was[pos]) ? [i] : []))
  if (hits.length && hits.length >= was.filter((r) => same(r, was[pos])).length) return hits.reduce((a, b) => (Math.abs(b - pos) < Math.abs(a - pos) ? b : a))
  // edited where it stands: every other rule is the same
  return now.length === was.length && now.every((r, i) => i === pos || same(r, was[i])) ? pos : null
}

/** The list after the rule at `from` was put at `to`, as Proxmox does it. */
const moved = (rows, from, to) => { const rest = rows.filter((_, i) => i !== from); return [...rest.slice(0, to), rows[from], ...rest.slice(to)] }
const sameList = (a, b) => a.length === b.length && a.every((r, i) => same(r, b[i]))

// ---- rules ----

export const ruleForm = (r) => ({
  type: r?.type ?? 'in', enable: r ? r.enable === true : true, action: r && r.type !== 'group' ? r.action ?? '' : 'ACCEPT', group: r?.type === 'group' ? r.action ?? '' : '',
  ...Object.fromEntries(['macro', 'proto', 'source', 'sport', 'dest', 'dport', 'iface', 'log', 'comment'].map((k) => [k, r?.[k] ?? ''])),
})
/** Which fields the form has: a group takes nothing but an interface, a macro brings its protocol, only some protocols have ports. A rule of a
 * security group (`inGroup`) has no interface here, and neither has one of the cluster (`inGroup` = 'cluster'). */
export function ruleFields(f, inGroup = false) {
  if (inGroup) return ruleFields(f).filter((k) => k !== 'iface')
  if (f.type === 'group') return ['type', 'enable', 'group', 'iface', 'comment']
  const service = f.macro ? [] : ['proto', ...(WITH_PORTS.includes(f.proto) ? ['sport', 'dport'] : [])]
  return ['type', 'enable', 'action', 'macro', ...service, 'source', 'dest', 'iface', 'log', 'comment']
}
/** The whole rule as the API takes it. */
export function ruleBody(f, inGroup = false) {
  const shown = ruleFields(f, inGroup)
  const text = Object.fromEntries(['macro', 'proto', 'source', 'dest', 'sport', 'dport', 'iface', 'log', 'comment'].map((k) => [k, shown.includes(k) ? trimmed(f[k]) : null]))
  return { type: f.type, action: f.type === 'group' ? f.group : f.action, enable: f.enable, ...text }
}
const ruleValue = (r, k) => (!r ? null : k === 'enable' ? yes(r.enable) : k === 'type' ? TYPES[r.type] ?? r.type : r[k] ?? null)
const ruleChanges = (was, now) => RULE_KEYS.map((k) => ({ key: k, label: RULE_LABELS[k], before: ruleValue(was, k), after: ruleValue(now, k) })).filter((c) => c.before !== c.after)

// ---- options ----

const DEFAULT = ''
/** 'on', 'off', a policy, '' for Proxmox's default, or null: set to something that makes no sense. */
export const optionsForm = (o) => Object.fromEntries(OPTIONS.map(({ key }) => {
  const v = o.values[key]
  return [key, !o.set.includes(key) ? DEFAULT : typeof v === 'boolean' ? (v ? 'on' : 'off') : v ?? null]
}))
const optionText = (o, key) => { const x = option(o, key); return x.set ? x.text : x.known ? `${x.text} (default)` : 'Default' }

const CONFIRM_DELETE = (label) => [{ key: 'name', label, before: 'In the list', after: 'Deleted' }]
const listOf = (rows, name) => rows?.find((x) => x.name === name)
const changesOf = (rows) => rows.map(([key, label, before, after]) => ({ key, label, before: before ?? null, after: after ?? null })).filter((c) => c.before !== c.after)
const MATCH = (nomatch) => (nomatch == null ? 'Unknown' : nomatch ? 'Excluded (nomatch)' : 'In the set')
const quiet = 'Nothing changed yet.'

/**
 * @typedef {{ op: string, group?: string, cluster?: boolean, on?: boolean, pos?: number, name?: string, cidr?: string, up?: boolean, seen: any }} Target
 *   what was clicked; `seen`: the firewall at that moment. `op` as the API names it, and `rule_toggle` (a rule_edit). `group`: the security group
 *   the operation is about, or whose rule it is; `cluster`: the rule is the cluster's own; without both it is the guest's. `on`: of `enable`, what the firewall is to be
 * @typedef {{ op: string, title: string, submit: string, danger: boolean, what: [string, string][], digest: string|null, at: any, form: any, body: any,
 *   changes: { key: string, label: string, before: string|null, after: string|null }[], did: string, missing: { text: string, field?: string }|null, gone: string|null, ownName: string|null, object: string|null }} Plan
 *   what: what the dialog is about, as rows of its table (a name can be long, so it is not in the title); did: the same in a message;
 *   missing: what the person has to do first; gone: what the dialog is about does not exist any more; ownName: this name is typed, always;
 *   object: the group, alias or IP set it is about, as the API wants its name typed when a change of the cluster closes a guest
 */

/** Whose rule is it, as `ruleFields` wants it: false the guest's, true a security group's, or 'cluster'. @param {Target} t */
export const ruleOwner = (t) => (t.cluster ? 'cluster' : !!t.group)
/** The list a rule's dialog is about: the guest's, the security group's or the cluster's; null when it is gone or was not read. @param {Target} t @param {any} d */
export const rulesOf = (t, d) => (t.cluster ? d.cluster?.rules : t.group ? d.groups?.find((g) => g.group === t.group)?.rules : d.rules) ?? null

/** @param {Target} t @param {any} d the firewall now @param {Record<string, any>} [edits] @returns {Plan} */
export function planOf(t, d, edits = {}) {
  const base = { op: t.op, danger: false, what: [], at: {}, changes: [], missing: null, gone: null, ownName: null, object: (t.group ?? t.name ?? null)?.toLowerCase() ?? null }
  const done = (p) => ({ ...base, did: p.title, ...p, missing: p.missing ?? (p.body && 'changes' in p && !p.changes.length ? { text: quiet } : null) })
  const deletes = t.op.endsWith('_delete')
  const lost = (what, title, submit = deletes ? 'Delete' : t.op.endsWith('_add') ? 'Add' : 'Save') => done({ title, submit, danger: deletes, digest: null, form: edits, body: null, gone: `${what} in the meantime. Close this and look at the list.` })

  if (t.op === 'options') {
    const title = 'Edit options'
    if (!d.options) return lost('The options could not be read again', title)
    const was = optionsForm(d.options)
    const form = { ...was, ...edits }
    const touched = OPTIONS.filter(({ key }) => form[key] !== was[key])
    const set = touched.filter(({ key }) => form[key] !== DEFAULT).map(({ key, values }) => [key, values ? form[key] : form[key] === 'on'])
    const unset = touched.filter(({ key }) => form[key] === DEFAULT).map(({ key }) => key)
    const word = (key, v) => (v === DEFAULT ? (KNOWN_DEFAULT[key] ? `${KNOWN_DEFAULT[key]} (default)` : 'Default') : v === 'on' ? 'On' : v === 'off' ? 'Off' : v)
    return done({ title, submit: 'Save', digest: d.options.digest, form, body: { set: Object.fromEntries(set), unset },
      changes: touched.map(({ key, label }) => ({ key, label, before: optionText(d.options, key), after: word(key, form[key]) })) })
  }

  if (t.op.startsWith('group_')) {
    const add = t.op === 'group_add'
    const title = `${{ group_add: 'Add', group_edit: 'Edit', group_delete: 'Delete' }[t.op]} security group`
    const head = add ? null : d.groups?.find((g) => g.group === t.group)
    if (!add && !head) return lost(`The security group ${t.group} was deleted`, title)
    const common = { title, did: `${title} ${t.group}`, what: [['Security group', t.group]], digest: listDigest(d.groups), at: { group: t.group } }
    if (t.op === 'group_delete') return done({ ...common, what: [['Name', t.group]], submit: 'Delete', danger: true, form: {}, body: {}, ownName: t.group, changes: CONFIRM_DELETE('Security group') })
    const form = { ...(add ? { name: '' } : {}), comment: head?.comment ?? '', ...edits }
    const comment = trimmed(form.comment)
    if (!add) return done({ ...common, submit: 'Save', form, body: { comment }, changes: changesOf([['comment', 'Comment', head.comment, comment]]) })
    const name = trimmed(form.name)?.toLowerCase() ?? null
    return done({ ...common, did: `${title} ${name ?? ''}`.trim(), what: [], at: {}, object: name, submit: 'Add', form, body: { name, comment },
      changes: changesOf([['name', 'Name', null, name], ['comment', 'Comment', null, comment]]), missing: name ? null : { text: 'Enter a name.', field: 'name' } })
  }

  if (t.op === 'cluster_options') {
    const title = 'Change policy in'
    const o = d.cluster.options
    if (!o) return lost('The options could not be read again', title)
    const was = o.set.includes('policy_in') ? o.values.policy_in ?? null : DEFAULT
    const form = { policy_in: was, ...edits }
    const after = form.policy_in === DEFAULT ? `${KNOWN_DEFAULT.policy_in} (default)` : form.policy_in
    return done({ title, did: form.policy_in === was ? title : `${title} to ${after}`, submit: 'Save', digest: o.digest, form, body: { policy_in: form.policy_in || null },
      changes: form.policy_in === was ? [] : [{ key: 'policy_in', label: 'Policy in', before: optionText(o, 'policy_in'), after }] })
  }
  if (t.op === 'enable') {
    const word = t.on ? 'Turn on' : 'Turn off'
    const title = `${word} the firewall`
    if (!d.cluster.options) return lost('The options could not be read again', title, word)
    const text = (v) => (v ? 'On' : 'Off')
    return done({ title, submit: word, danger: true, digest: d.cluster.options.digest, form: {}, body: { enable: t.on }, ownName: d.name ?? null, changes: [{ key: 'enable', label: 'Firewall of the cluster', before: d.unsure ? 'Not known' : text(d.cluster.enabled), after: text(t.on) }],
      // `unsure`: what the page shows is from before a change whose outcome is not known, so that turning it off is not refused for it: the API knows
      missing: d.cluster.enabled === t.on && !(d.unsure && !t.on) ? { text: `The firewall is ${t.on ? 'on' : 'off'} already.` } : d.name ? null : { text: 'The cluster\'s name could not be read: reload the page.' } })
  }

  const owner = ruleOwner(t)
  const inGroup = t.op.startsWith('rule_') && !!t.group
  const as = t.cluster ? 'cluster_' : '' // the cluster's own rules have operations of their own
  const whose = t.cluster ? ' of the cluster' : inGroup ? ` of ${t.group}` : ''
  const rulesIn = (x) => rulesOf(t, x)
  const rules = rulesIn(d)
  const ofGroup = inGroup ? [['Security group', t.group]] : []
  const inIt = inGroup ? { group: t.group } : {}
  if (t.op === 'rule_add') {
    if (owner && !rules) return lost(t.cluster ? 'The cluster\'s rules could not be read again' : `The security group ${t.group} was deleted or could not be read`, 'Add rule')
    const form = { ...ruleForm(null), ...edits }
    const rule = ruleBody(form, owner)
    // the API refuses it too: what is added twice by a request that was made twice, or by a person who did not know that it was saved
    const there = rules?.[0] && same(rules[0], rule)
    return done({ op: `${as}rule_add`, title: 'Add rule', did: t.cluster ? 'Add rule to the cluster' : inGroup ? `Add rule to ${t.group}` : 'Add rule', submit: 'Add as rule 0', digest: listDigest(rules), at: inIt, what: ofGroup, form, body: { rule }, changes: ruleChanges(null, rule),
      missing: !rule.action ? { text: 'Choose a security group.', field: 'group' } : there ? { text: 'The same rule is rule 0 already: change a value.' } : null })
  }
  if (t.op.startsWith('rule_')) {
    const seen = rulesIn(t.seen)
    const was = seen[t.pos]
    const word = { rule_edit: 'Edit', rule_move: 'Move', rule_delete: 'Delete', rule_toggle: was.enable ? 'Turn off' : 'Turn on' }[t.op]
    const pos = rules ? relocate(seen, t.pos, rules) : null
    if (pos === null) return lost('This rule was changed or deleted', `${word} rule ${t.pos}`, t.op === 'rule_edit' ? 'Save' : word)
    const row = rules[pos]
    const common = { op: as + t.op, title: `${word} rule ${pos}`, did: `${word} rule ${pos}${whose}`, submit: word, digest: listDigest(rules), at: { ...inIt, pos }, what: [...ofGroup, ['Rule', ruleText(row)]] }
    if (t.op === 'rule_delete') return done({ ...common, danger: true, form: {}, body: {}, changes: [{ key: 'rule', label: `Rule ${pos}`, before: 'In the list', after: 'Deleted' }] })
    if (t.op === 'rule_move') {
      // the place that "Move up" or "Move down" named when it was clicked, wherever the rule is now: counted from there, a move that was saved would be made twice
      const form = { to: String(Math.min(Math.max(t.pos + (t.up ? -1 : 1), 0), rules.length - 1)), ...edits }
      const to = Number(form.to)
      const there = pos === to ? `the rule is at position ${to} already` : sameList(rules, moved(seen, t.pos, to)) ? 'the rules are in that order already' : null
      return done({ ...common, form, body: { to }, changes: changesOf([['to', 'Position', String(pos), form.to]]), missing: there && { text: `Nothing to change: ${there}.` } })
    }
    if (t.op === 'rule_toggle') {
      // the rule as it is, not as a form would have it: what the API does not take it names, and nothing is dropped on the way
      const rule = { ...Object.fromEntries(RULE_KEYS.map((k) => [k, row[k] ?? null])), enable: !was.enable }
      return done({ ...common, op: `${as}rule_edit`, form: {}, body: { rule }, changes: ruleChanges(row, rule), missing: row.enable === rule.enable ? { text: `The rule is ${rule.enable ? 'on' : 'off'} already.` } : null })
    }
    const form = { ...ruleForm(row), ...edits }
    const rule = ruleBody(form, owner)
    return done({ ...common, submit: 'Save', form, body: { rule }, changes: ruleChanges(row, rule), missing: rule.action ? null : { text: 'Choose a security group.', field: 'group' } })
  }

  const entry = t.op.startsWith('entry_')
  const alias = t.op.startsWith('alias_')
  const kind = alias ? 'alias' : 'IP set'
  const rows = alias ? d.aliases : d.ipsets
  const digest = listDigest(rows)
  const head = t.op === 'alias_add' || t.op === 'ipset_add' ? null : listOf(rows, t.name)
  const verb = t.op.endsWith('_add') ? 'Add' : t.op.endsWith('_edit') ? 'Edit' : 'Delete'
  const Kind = alias ? 'Alias' : 'IP set'
  const title = `${verb} ${entry ? 'entry' : kind}`
  if (t.name && !head) return lost(`The ${kind} ${t.name} was renamed or deleted`, title)

  if (entry) {
    const at = { name: t.name }
    const about = { title, at, what: [[Kind, t.name], ...(t.cidr ? [['Entry', t.cidr]] : [])], did: `${title} ${t.cidr ? `${t.cidr} of` : 'to'} ${t.name}` }
    const digestOf = head.entries_digest ?? null
    if (t.op === 'entry_add') {
      const form = { cidr: '', nomatch: false, comment: '', ...edits }
      const body = { cidr: trimmed(form.cidr), nomatch: form.nomatch, comment: trimmed(form.comment) }
      return done({ ...about, submit: 'Add', digest: digestOf, form, body,
        changes: changesOf([['cidr', 'Address', null, body.cidr], ['nomatch', 'Match', null, MATCH(form.nomatch)], ['comment', 'Comment', null, body.comment]]),
        missing: body.cidr ? null : { text: 'Enter an address, a network or an alias.', field: 'cidr' } })
    }
    const e = head.entries?.find((x) => x.cidr === t.cidr)
    if (!e) return lost(`The entry ${t.cidr} was changed or deleted`, title)
    const common = { ...about, digest: digestOf }
    if (t.op === 'entry_delete') return done({ ...common, submit: 'Delete', danger: true, form: {}, body: { cidr: t.cidr }, changes: [{ key: 'cidr', label: 'Entry', before: MATCH(e.nomatch), after: 'Deleted' }] })
    const form = { nomatch: e.nomatch === true, comment: e.comment ?? '', ...edits }
    const comment = trimmed(form.comment)
    return done({ ...common, submit: 'Save', form, body: { cidr: t.cidr, nomatch: form.nomatch, comment }, changes: changesOf([['nomatch', 'Match', MATCH(e.nomatch), MATCH(form.nomatch)], ['comment', 'Comment', e.comment, comment]]) })
  }

  if (t.op.endsWith('_delete')) {
    return done({ title, did: `${title} ${t.name}`, what: [['Name', t.name]], submit: 'Delete', danger: true, digest, at: { name: t.name }, form: {}, body: {}, ownName: t.name,
      changes: [{ key: 'name', label: Kind, before: alias ? head.cidr : 'In the list', after: 'Deleted' }] })
  }
  const add = t.op.endsWith('_add')
  const scope = d.known ? 'dc' : 'guest'  // `withObjects`: it is the cluster's
  // an IP set ipfilter-net<n>, and an alias that one names: the form has the comment only. What was typed before it became one stays
  const fixed = !add && (alias ? reservedBy(d.ipsets, head.name, scope).length > 0 : !!reservedNic(head.name))
  const form = { ...(fixed ? {} : { name: head?.name ?? '', ...(alias ? { cidr: head?.cidr ?? '' } : {}) }), comment: head?.comment ?? '', ...edits }
  const name = trimmed(form.name ?? head?.name)?.toLowerCase() ?? null  // Proxmox keeps these names in lower case
  const comment = trimmed(form.comment)
  const cidr = alias ? { cidr: trimmed(form.cidr ?? head?.cidr) } : {}
  const renamed = !add && name !== head.name.toLowerCase()
  return done({
    title, did: `${title} ${add ? name ?? '' : t.name}`.trim(), what: add ? [] : [[Kind, t.name]], submit: add ? 'Add' : 'Save', digest, at: add ? {} : { name: t.name }, object: add ? name : base.object, form,
    body: add ? { name, ...cidr, comment } : { ...cidr, comment, ...(renamed ? { rename: name } : {}) },
    changes: changesOf([['name', 'Name', head?.name, add || renamed ? name : head.name], ...(alias ? [['cidr', 'Address', head?.cidr, cidr.cidr]] : []), ['comment', 'Comment', head?.comment, comment]]),
    missing: !name ? { text: 'Enter a name.', field: 'name' } : alias && !cidr.cidr ? { text: 'Enter an address or a network.', field: 'cidr' } : null,
  })
}

/**
 * How a person takes a change of the cluster back in Proxmox, from what the dialog had: for a change whose answer was lost, so it says "if". The end of a sentence that names
 * Proxmox's page. One whose answer came has the API's own words (`by_hand` of the check). @param {Plan} p @returns {string}
 */
export function backOf(p) {
  const [kind, verb] = [p.op.replace(/^cluster_/, ''), p.op.split('_').at(-1)]
  if (p.op === 'enable') return 'set Firewall to No in the options'
  if (p.op === 'cluster_options') return `set Input Policy to ${p.changes[0]?.before ?? KNOWN_DEFAULT.policy_in} in the options`
  const value = (label) => p.what.find(([k]) => k === label)?.[1]
  if (kind.startsWith('rule_')) {
    const at = p.at.group ? `Security Group, ${p.at.group}: ` : ''
    const rule = verb === 'add' ? ruleText(p.body.rule) : value('Rule')
    return at + { add: `if this rule is there, delete it: ${rule}`, delete: `if this rule is gone, add it again as rule ${p.at.pos}: ${rule}`, edit: `make rule ${p.at.pos} what it was: ${rule}`,
      move: `if this rule is at position ${p.body.to}, move it back to position ${p.at.pos}: ${rule}` }[verb]
  }
  const before = p.changes.filter((c) => c.before != null).map((c) => `${c.label} ${c.before}`).join(', ')
  if (kind.startsWith('entry_')) {
    const entry = `the entry ${p.body.cidr} of the IP set ${p.at.name}`
    return { add: `if it is there, delete ${entry}`, delete: `if it is gone, add ${entry} again${before.includes('nomatch') ? ', with nomatch' : ''}`, edit: `make ${entry} what it was: ${before}` }[verb]
  }
  const word = { group: 'security group', alias: 'alias', ipset: 'IP set' }[kind.split('_')[0]]
  if (verb === 'add') return `if it is there, delete the ${word} ${p.body.name}`
  const one = `the ${word} ${p.at.name ?? p.at.group}`
  return verb === 'delete' ? `if it is gone, add ${one} again${kind === 'alias_delete' ? `: ${p.changes[0].before}` : ''}` : `make ${one} what it was: ${before || 'without a comment'}`
}

// ---- what the check says ----

/** Does the guest filter after the change, and why not, in phase 1's words. @param {any} inbound `inbound_after` @param {any} d @param {{ node: string, vmid: number, status: string }} vm */
export function filtersAfter(inbound, d, vm) {
  if (inbound.filters_now) {
    const left = inbound.unfiltered_nics ?? []
    const why = left.length ? [notOn(left)] : []
    if (vm.status !== 'running') return { tone: 'none', label: 'Filters when it runs', why: ['the guest is not running', ...why] }
    if (!left.length) return { tone: 'good', label: 'Filtering', why }
    // counted only when the NICs the page has read are those of the check
    const counted = left.every((k) => d.nics?.some((n) => n.key === k))
    return { tone: 'warn', label: counted ? `Filtering on ${d.nics.length - left.length} of ${d.nics.length} NICs` : 'Not filtering on every NIC', why }
  }
  const { why } = guestRuleStatus({ type: 'in', active: false, why: inbound.why, enable: true, iface: null }, { node: vm.node, vmid: vm.vmid, nics: d.nics, verified: d.verified, backend: d.node_backend, errors: d.errors ?? [] })
  return inbound.why.includes('unknown') ? { tone: 'unknown', label: 'Unknown', why } : { tone: 'warn', label: 'Not filtering', why }
}

/** Is the guest closed after the change as it was before? Then its name is not typed, and the dialog says "as before". @param {any} answer of the check */
export const staysClosed = ({ was_closed, confirm_needed, inbound_after: i }) => was_closed === true && !confirm_needed && !i.accept_rules.length && (i.policy_in !== 'ACCEPT' || !!i.closed_by) && !i.why.includes('guest_off')

/**
 * The chip of a guest that accepts no new connection. While nothing filters, or that is not known, everything may still arrive: "would be … once it filters".
 * @param {any} inbound `inbound_after` @param {boolean} before it accepted none before either
 */
export function closedChip({ why, unfiltered_nics }, before) {
  const later = ['cluster_off', 'nic_off', 'unknown'].some((c) => why.includes(c))
  const where = unfiltered_nics?.length && !why.includes('nic_off') ? ' on the filtered NICs' : ''
  const said = later ? `would be accepted${where} once it filters` : `${before ? 'is' : 'will be'} accepted${where}`
  return { tone: before ? 'none' : 'warn', label: `No inbound connection ${said}${before ? ', as before' : ''}` }
}

/** The fields of the form that are on the screen: only there can an error stand. @param {string} op @param {any} form */
export const fieldsShown = (op, form, inGroup = false) => (op === 'rule_add' || op === 'rule_edit' ? ruleFields(form, inGroup) : Object.keys(form))
/** What the table calls a value that has no field on the screen. @param {string} key */
export const valueLabel = (key) => (key === 'rule' ? 'Rule' : RULE_LABELS[key] ?? key)

/** The errors of fields under the names the form has for them. A new alias's name is `name`, a changed one `rename`; a group's name is the rule's action. */
export function fieldErrors(errors, form) {
  const to = (k) => (k === 'rename' ? 'name' : k === 'action' && form.type === 'group' ? 'group' : k)
  return Object.fromEntries(Object.entries(errors ?? {}).map(([k, text]) => [to(k), text]))
}

const CHECKS = {
  guard_not_set: 'Lockout guard: not set up', console_guest: 'Lockout guard: the guest Overvisor runs on', console_guest_unknown: 'Lockout guard: cannot tell whether Overvisor runs here',
  console_guest_missing: 'Lockout guard: the guest named for Overvisor', cluster_not_whole: 'Lockout guard: cluster not complete',
  backend_unverified: 'Lockout guard: firewall backend', writes_not_configured: 'Ops token',
  usage_unknown: 'Lockout guard: who uses it is not known', reaches_vnet: 'Lockout guard: used by the rules of a VNet',
  endpoint_silent: 'Lockout guard: a node does not answer', read_too_slow: 'Lockout guard: reading the cluster took too long', no_way_back: 'Lockout guard: it could not be taken back', ha_moving: 'Lockout guard: HA is moving a guest',
}
const door = (check) => { const n = doorName(check); return n && `Lockout guard: ${n[0].toLowerCase()}${n.slice(1)}` }
export const checkName = (check) => CHECKS[check] ?? door(check) ?? check

const NOT_CHANGED = {
  guard_not_set: 'Used by the nodes',
  reaches_vnet: 'Used by VNet rules', usage_unknown: 'Use not known', console_guest: 'Used by Overvisor\'s guest', console_guest_unknown: 'Overvisor\'s guest not known',
}
const sentences = (no) => [no.reason, no.fix].filter(Boolean).join(' ')
/**
 * The status of an object of the cluster that cannot be changed: the chip, and why and how to fix it; null when it can be changed. `usage_unknown` holds for every object
 * alike, so its reason is the page's (`withObjects`) and not repeated here. @param {any} o its row of `/firewall/objects`; undefined: it has none
 * @returns {import('./firewall').Status|null}
 */
export function objectChip(o) {
  if (!o) return { tone: 'unknown', label: NOT_CHANGED.usage_unknown, why: ['Overvisor did not say who uses it. Change it in Proxmox.'] }
  const check = o.write_blocked?.check
  if (!check) return null
  const label = NOT_CHANGED[check] ?? checkName(check)
  return { tone: /unknown/.test(check) ? 'unknown' : 'none', label, why: check === 'usage_unknown' ? [] : [sentences(o.write_blocked)] }
}

/**
 * The security groups and IP sets of the cluster that name an alias or an IP set, also those that nobody uses: Proxmox's name stays used by them (`used_by` of app/fwuse.py).
 * In them a bare name is the cluster's. `partial`: a list was not read, so there may be more.
 * @param {any} d /firewall @param {'alias'|'ipset'} kind @param {string} name @returns {{ by: { kind: 'group'|'ipset', name: string, rules: number[] }[], partial: boolean }}
 */
export function namedBy(d, kind, name) {
  const forms = [name, `dc/${name}`].map((x) => `${kind === 'ipset' ? '+' : ''}${x}`.toLowerCase())
  const names = (text) => String(text ?? '').split(',').some((part) => forms.includes(part.trim().toLowerCase()))
  const groups = (d.groups ?? []).map((g) => ({ kind: 'group', name: g.group, rules: (g.rules ?? []).flatMap((r, i) => (names(r.source) || names(r.dest) ? [r.pos ?? i] : [])) })).filter((g) => g.rules.length)
  const sets = (d.ipsets ?? []).filter((s) => s.entries?.some((e) => names(e.cidr))).map((s) => ({ kind: 'ipset', name: s.name, rules: [] }))
  return { by: [...groups, ...sets], partial: !d.groups || !d.ipsets || d.groups.some((g) => !g.rules) || d.ipsets.some((s) => !s.entries) }
}

/**
 * The cluster's firewall and what `/firewall/objects` says of its groups, aliases and IP sets, as one: `planOf` needs the digest of the entries, the page who
 * uses what. `objects` null: it was not read, and nothing can be changed. It must have been read before the firewall: then the digest of a set is never
 * younger than the entries on the page, and a change made in between is refused instead of overwritten.
 * When it cannot be told who uses one object, the API refuses every change, also of a name that does not exist yet: that is then the page's own reason.
 * @param {any} d @param {any|null} objects @param {{ reason: string, fix: string }} notRead
 */
export function withObjects(d, objects, notRead) {
  const of = (list, field) => new Map((objects?.[list] ?? []).map((o) => [o[field], o]))
  const known = { group: of('groups', 'group'), alias: of('aliases', 'name'), ipset: of('ipsets', 'name') }
  const unknown = objects?.writable === true ? [...known.group.values(), ...known.alias.values(), ...known.ipset.values()].find((o) => o.write_blocked?.check === 'usage_unknown')?.write_blocked : null
  const no = unknown ? { ...unknown, reason: unknown.reason.replace(/^It cannot be told who uses it\./, 'Who uses the security groups, aliases and IP sets cannot be told.') } : objects?.write_blocked ?? null
  return {
    ...d, writable: objects?.writable === true && !unknown, write_blocked: objects ? no : { check: 'unknown', ...notRead },
    ipsets: d.ipsets?.map((s) => ({ ...s, entries_digest: known.ipset.get(s.name)?.entries_digest ?? null })) ?? null, known,
  }
}

// AnyEvent::HTTP, with which a Proxmox node asks another: 596 to 599, the connection broke after it was made. Which node then has the
// change is not known, and neither is it when a gateway gave up.
const HALFWAY = [502, 503, 504, 596, 597, 598, 599]
// Every `error` of the API at these routes, but for `write_uncertain`: each says that nothing was saved. A gateway can send JSON with an `error` of its own.
const API_CODES = ['pve_refused', 'pve_error', 'pve_unauthorized', 'audit_failed', 'writes_not_configured', 'cluster_unreachable', 'cluster_misconfigured', 'identity_not_checked', 'lockout_guard', 'not_managed', 'invalid', 'bad_request',
  'changed', 'in_use', 'not_empty', 'locked', 'moved', 'not_found', 'confirm_needed', 'confirm_mismatch', 'rate_limited', 'forbidden', 'csrf', 'unauthenticated', 'signed_out', 'duplicate_cluster', 'watch_running', 'busy', 'state_failed', 'fresh_signin', 'fresh_signin_unusable']
/**
 * Was the change saved? True: that is not known. Then it may be there, and the same request must not be sent once more.
 * Of what the API answers, only `write_uncertain` says so; an answer that is not the API's says nothing at all. @param {any} e what `change` threw
 */
export const outcomeUnknown = (e) => ['write_uncertain', 'network', 'invalid_answer'].includes(e?.code) || (e?.code === 'pve_refused' && HALFWAY.includes(e.body?.upstream_status))
  || (e?.status != null && (!e.code || (e.status >= 500 && !API_CODES.includes(e.code))))

const ofWhom = (u) => (u.level === 'cluster' ? ' of the cluster' : u.level === 'node' ? ` of ${u.node}` : u.vmid != null ? ` of guest ${u.name ?? u.vmid}` : u.group ? ` of security group ${u.group}` : '')
const usedText = (u) => ('rule' in u ? `rule ${u.rule}${ofWhom(u)}` : `IP set ${u.ipset}${ofWhom(u)}, entry ${u.cidr}`)
const USED = 10
const usedList = (rows) => (rows ?? []).slice(0, USED).map(usedText).join('; ') + (rows?.length > USED ? ` and ${rows.length - USED} more` : '')
/**
 * A refusal in words: which check, why, and how to fix it. @param {any} e an OpsError @param {boolean} [asked] it was only the check that failed
 * @param {'guest'|'cluster'} [whose] whose firewall it is about @returns {{ check: string, why: string, fix: string }}
 */
export function refusal(e, asked = false, whose = 'guest') {
  const b = e?.body ?? {}
  const its = whose === 'cluster' ? 'the cluster\'s' : 'this guest\'s'
  const say = (check, why, fix) => ({ check, why, fix })
  const LOOK = 'Look at the values on the page before you try again.'
  const again = asked ? 'check again' : 'try again'
  const detail = b.detail && typeof b.detail === 'string' ? b.detail : String(e?.message ?? e)
  const sentence = /[.!?]$/.test(detail) ? detail : `${detail}.`
  const status = b.upstream_status ? ` (${b.upstream_status})` : ''
  if (!asked && outcomeUnknown(e)) {
    // an error that is no refusal, and another firewall than before: the API's sentence has Proxmox's words and what it found
    const found = e.code === 'write_uncertain' ? /^(Proxmox answered .*\.) It is not known whether this change was saved\./s.exec(detail)?.[1] : null
    if (found) return say('Proxmox answered with an error', `${found} It was not sent again. Whether the change was saved is not known.`, LOOK)
    if (e.code === 'write_uncertain') return say('No answer from Proxmox', `${b.upstream_status ? `Proxmox answered ${b.upstream_status}` : 'The request reached Proxmox but no answer came back'}. It was not sent again. Whether the change was saved is not known.`, LOOK)
    if (e.code === 'pve_refused') return say('No answer from Proxmox', `Proxmox lost the connection on the way${status}: ${sentence} Whether the change was saved is not known.`, LOOK)
    if (e.code === 'network') return say('No answer from Overvisor\'s API', 'overvisor-api does not answer. Whether the change was saved is not known.', LOOK)
    return say('No answer from Overvisor\'s API', `${e.code === 'invalid_answer' ? 'What came back could not be read' : `What came back is not from overvisor-api (${e.status})`}. Whether the change was saved is not known.`, LOOK)
  }
  switch (e?.code) {
    case 'lockout_guard': return say(checkName(b.check), b.reason, b.fix)
    case 'not_managed':
      // without a reason of the policy its config could not be read, so whether Overvisor manages it is not known
      if (Array.isArray(b.blocks) && !b.blocks.length) return say('Container\'s config not read', sentence, `${asked ? 'Check' : 'Try'} again in a moment, or change this guest's firewall in Proxmox.`)
      return say('Container not managed by Overvisor', sentence, 'Change this guest\'s firewall in Proxmox.')
    case 'invalid': return say('Values', detail.replace(/^Not sent to Proxmox: /, ''), b.errors?.rule ? 'Change a value, or close this: the rule is in the list.' : 'Correct the values named here.')
    case 'changed': return say('Changed in the meantime', `${its[0].toUpperCase()}${its.slice(1)} firewall was changed in the meantime. Nothing was saved.`, 'Look at the current values, then try again.')
    case 'in_use': {
      // a new name that so far means the cluster's object, or SDN's
      const means = /: there it means (.+), and would mean (?:this guest's|the cluster's) instead$/.exec(detail)?.[1]
      if (means) return say('Name is used', `The name is used by ${usedList(b.used_by)}. There it means ${means}, and would mean ${its} instead.`, 'Choose another name, or change what uses it first.')
      const because = /: a rule (that names it .+)$/.exec(detail)?.[1] // an address of the other IP version
      return say('Still used', `It is used by ${usedList(b.used_by) || 'a rule or an entry'}.${because ? ` A rule ${because}.` : ''}`, 'Change or delete what uses it first.')
    }
    case 'not_empty': if (b.rules) return say('Not empty', `This security group still has ${b.rules === 1 ? '1 rule' : `${b.rules} rules`}.`, 'Remove its rules first.')
      return say('Not empty', `This IP set still has ${b.entries === 1 ? '1 entry' : `${b.entries} entries`}.`, 'Remove its entries first.')
    case 'locked': return say('Guest is locked', detail, `Wait until the task has ended, then ${again}.`)
    case 'moved': return say('Guest has moved', sentence, 'Close this and open the tab again.')
    case 'not_found': return say('Not found', sentence, 'Close this and look at the list.')
    case 'confirm_needed': return say('Name to confirm', whose === 'cluster' ? 'After this change the firewall of a guest allows no new inbound connection, and the name was not typed.' : 'The name typed is not the guest\'s name in Proxmox now.', 'Close this and open it again to see the current name.')
    case 'confirm_mismatch': return say('Name to confirm', sentence, 'Type that name exactly.')
    case 'pve_refused': return say('Proxmox refused', [detail, ...Object.entries(b.errors ?? {}).map(([k, t]) => `${k}: ${t}`)].join(' ') + status, 'Correct what Proxmox names, then try again.')
    case 'audit_failed': return say('Audit log', detail, 'Check the disk space and the rights of the API\'s audit directory.')
    case 'watch_running': return say('Check of the last change', sentence, null)
    case 'busy': return say('Network of a node', sentence, whose === 'cluster' ? 'Wait until that node answers again. The cluster\'s firewall can still be turned off.' : 'Wait until that node answers again.')
    case 'state_failed': return say('Way back', sentence, 'Check the disk space and the rights of the API\'s state directory.')
    case 'rate_limited': return say('Too many requests', sentence, `Wait a moment, then ${again}.`)
    case 'forbidden': return say('Not allowed', sentence, 'Ask somebody who may change this cluster.')
    case 'csrf': return say('Not allowed', sentence, 'Reload the page.')
    case 'fresh_signin': case 'fresh_signin_unusable': return say('Fresh sign-in', sentence, null)
    case 'unauthenticated': case 'signed_out': return say('Signed out', sentence, 'Reload the page to sign in.')
    case 'writes_not_configured': return say('Ops token', detail, `Add an ops token for this cluster, or change ${its} firewall in Proxmox.`)
    case 'pve_unauthorized': return asked ? say('Read token', `Proxmox refused Overvisor's read token${status}. Nothing was sent.`, 'Check the read token of this cluster and its role.')
      : say('Ops token', `Proxmox refused Overvisor's token${status}. Nothing was saved.`, `Check the ops token of this cluster: its secret, and the privilege ${whose === 'cluster' ? 'Sys.Modify on /' : 'VM.Config.Network for this guest'}.`)
    case 'pve_error': return say('Proxmox could not be read', `Proxmox answered with an error${status}. Nothing was sent.`, 'Check again. If it stays, look at the node in Proxmox.')
    case 'cluster_unreachable': return say('Cluster not reachable', 'No node of this cluster answers. Nothing was sent.', 'Check the network between Overvisor and the nodes.')
    case 'network': return say('Overvisor\'s API', 'overvisor-api does not answer. Nothing was sent.', 'Check again.')
    default: return say('Refused', sentence, 'Look at the current values, then try again.')
  }
}

/** Why the controls are off, each reason with its fix; [] when they are on. @param {any} d @param {{ allowed: boolean, reason: string|null }} gate @param {'guest'|'cluster'} [whose] */
export function blockedBy(d, gate, whose = 'guest') {
  const no = d.writable === true ? null : d.write_blocked ?? { check: 'unknown', reason: `Overvisor did not say whether ${whose === 'cluster' ? 'the cluster\'s' : 'this guest\'s'} firewall can be changed.`, fix: 'Change it in Proxmox.' }
  const out = no ? [{ reason: no.reason, fix: no.fix }] : []
  if (!gate.allowed && gate.reason !== no?.reason) out.push({ reason: gate.reason, fix: null })
  return out
}
