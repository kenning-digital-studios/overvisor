// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the Firewall tab of the Network page: every level and whether it really filters, then the rules, groups, aliases, IP
// sets, nodes and guests, from GET /firewall and GET /firewall/guests. Phase 3: the security groups, aliases and IP sets that only guests use can be changed, each
// through ChangeDialog; GET /firewall/objects says who uses each and which cannot be changed. Phase 4: the cluster's own rules, its `policy_in` and its firewall as a whole; GET /firewall/doors
// says what still reaches each node and whether that can be changed. The rules of the nodes are read only.
import { useEffect, useMemo, useRef, useState } from 'react'
import { IS_LIVE, getFirewall, getFirewallDoors, getFirewallGuests, getFirewallObjects } from '../../data'
import { currentCluster } from '../../lib/cluster'
import {
  aliasStatus, answersDisagree, anyRule, blacklistStatus, blocking, blocksOn, changeSign, clusterRuleStatus, dated, groupRuleStatus, guestStatus, isInactive, levelRows, mergeErrors, nodeRuleStatus, olderText, option, optionRows, outdated, partWhy,
  plural, refFilters, ruleCount, sortGuests, unsureNote, usedByNote,
} from '../../lib/firewall'
import { blockedBy, namedBy, objectChip, reservedBy, reservedNic, withObjects } from '../../lib/fwforms'
import { clusterSite } from '../../lib/fwsite'
import { clusterKey, reading, unsure, useWrites } from '../../lib/fwunsure'
import { RUNNING, useWatch, viewOf } from '../../lib/fwwatch'
import { invalidate } from '../../lib/invalidate'
import { useOutletContext } from '../../lib/router'
import { formatTimestamp } from '../../lib/time'
import { useAsync } from '../../lib/useAsync'
import { usePolling } from '../../lib/usePolling'
import { useWriteGate } from '../Gated'
import { card, muted } from '../ui'
import ChangeDialog from './ChangeDialog'
import { BLOCKED, Blocked, CLUSTER_BLOCKED, RESERVED, addButton, controls } from './Controls'
import { DoorsTable } from './Doors'
import { Aliases, IpSets } from './Lists'
import { Empty, Freshness, GuestLink, GuestLinks, InactiveToggle, NoData, NodeLink, NotRead, Notice, Section, Status, Table, Unread, WithMenu, dash, mono, td } from './parts'
import RulesTable from './RulesTable'
import { WatchHere } from './Watch'

const Unknown = () => <span className={muted}>Unknown</span>
const Count = ({ rules, note }) => (rules ? <><span className={mono}>{rules.on ?? '?'} / {rules.total}</span>{note && <span className="block text-xs">{note}</span>}</> : <Unknown />)

function Policy({ p }) {
  if (p === 'none') return dash
  if (p === 'cluster') return <span className={muted}>the cluster&apos;s</span>
  if (p === 'guest') return <span className={muted}>per guest</span>
  if (!p) return <Unknown />
  return <><span className={p.known ? mono : ''}>{p.text}</span>{p.known && !p.set && <span className={`block text-xs ${muted}`}>default</span>}</>
}

/** @param {{ rows: any[], menu: any }} p menu: of the row Cluster */
function Levels({ rows, menu }) {
  return (
    <Table label="Levels" testid="fw-levels" heads={['Level', 'Configured', 'Really filtering', 'Backend', 'Rules (on / total)', 'Policy in', 'Policy out', 'Policy forward']}>
      {rows.map((r) => (
        <tr key={r.key} data-testid="fw-level" data-level={r.key}>
          <th scope="row" className={`${td} whitespace-nowrap text-left font-medium`}>{r.node ? <NodeLink node={r.node} /> : <WithMenu menu={r.key === 'cluster' && menu}>{r.name}</WithMenu>}</th>
          <td className={td}>{r.configured}</td>
          <td className={`${td} min-w-[14rem]`}><Status status={r.status} /></td>
          <td className={td}>{r.backend}</td>
          <td className={td}><Count rules={r.rules} note={r.rulesNote} /></td>
          <td className={td}><Policy p={r.policyIn} /></td>
          <td className={td}><Policy p={r.policyOut} /></td>
          <td className={td}><Policy p={r.policyForward} /></td>
        </tr>
      ))}
    </Table>
  )
}

const Where = ({ u }) => (u.level === 'node' ? <NodeLink node={u.node} /> : u.level === 'vnet' ? <>the firewall of VNet <span className={mono}>{u.vnet}</span></> : 'the cluster rules')

/** Who names the group. An empty list is "not used" only when every place that might name it was read. */
function UsedBy({ g, d, guests, old, nameOf }) {
  const filters = (u) => (old ? null : refFilters(u, d, guests))
  const note = usedByNote(g, d, nameOf)
  if (!g.used_by.length) return <p className="text-sm" data-testid="fw-used-by"><span className="font-medium">Used by:</span> {note ?? 'not used by any rule'}</p>
  return (
    <div className="text-sm" data-testid="fw-used-by">
      <span className="font-medium">Used by:</span>{' '}
      {g.used_by.map((u, i) => (
        <span key={i}>
          {i ? ', ' : ''}{u.level === 'guest' ? <GuestLink vmid={u.vmid} name={nameOf(u.vmid)} />  : <Where u={u} />}
          <span className={muted}> (rule <span className={mono}>{u.pos}</span>{{ true: '', false: ', which does not filter there', null: ', not known whether it filters there' }[String(filters(u))]})</span>
        </span>
      ))}
      {note && <span className="block text-xs" data-testid="fw-used-by-partial">{note}</span>}
    </div>
  )
}

const KINDS = { group: 'security group', alias: 'alias', ipset: 'IP set' }
/** Who uses an alias or an IP set, straight or through a group or a set: what the lockout guard goes by. `o`: its row of /firewall/objects; undefined: none.
 * `named`: the groups and sets that name it (`namedBy`), whether somebody uses them or not. */
function Uses({ o, named, reading: pending }) {
  if (pending) return <span className={muted}>Reading…</span>
  if (!o) return <Unknown />
  const { guests } = o.uses
  const partial = o.uses.partial || named.partial
  // a name that Proxmox itself uses on every node: a rule or a group that names it too says nothing more
  const itself = o.uses.rules.filter((u) => u.level === 'builtin' && !u.via.length)
  const rules = itself.length ? itself : o.uses.rules
  const by = itself.length ? [] : named.by
  const through = (via) => via.map((v) => `${KINDS[v.kind]} ${v.name}`).join(' and ')
  return (
    <div className="min-w-[10rem] max-w-[20rem]" data-testid="fw-uses">
      {rules.slice(0, MOST).map((u, i) => (
        <span key={i} className="block">
          {u.level === 'builtin' ? 'Proxmox itself, on every node' : <><Where u={u} /> <span className={muted}>(rule <span className={mono}>{u.pos}</span>)</span></>}
          {u.via.length > 0 && <span className={muted}> through {through(u.via)}</span>}
        </span>
      ))}
      {rules.length > MOST && <span className="block">and {rules.length - MOST} more rules</span>}
      {by.slice(0, MOST).map((n) => (
        <span key={`${n.kind}/${n.name}`} className="block">
          {KINDS[n.kind]} <span className={mono}>{n.name}</span>{n.rules.length > 0 && <span className={muted}> ({n.rules.length > 1 ? 'rules' : 'rule'} <span className={mono}>{n.rules.join(', ')}</span>)</span>}
        </span>
      ))}
      {by.length > MOST && <span className="block">and {by.length - MOST} more groups and IP sets</span>}
      {guests.length > 0 && <span className="block"><GuestLinks guests={guests} /></span>}
      {!rules.length && !by.length && !guests.length && !partial && <span className={muted}>Not used</span>}
      {partial && <span className="block text-xs">{rules.length || by.length || guests.length ? 'There may be more: not everything could be read' : 'Not known: not everything could be read'}</span>}
    </div>
  )
}
const MOST = 5

/** Why one object cannot be changed, and the way out; its menu is named by it. */
const chipId = (kind, name) => `fw-why-${kind}-${name}`
const Why = ({ id, chip }) => (chip ? <span id={id} data-testid="fw-why-not" className="mt-0.5 block max-w-[20rem] font-sans font-normal"><Status status={chip} /></span> : null)

function Groups({ d, guests, old, errors, inactiveOnly, nameOf, now, ui }) {
  if (!d.groups) return <NotRead what="The security groups" why={partWhy(errors, 'cluster.groups')} />
  if (!d.groups.length) return <Empty>No security groups are configured.</Empty>
  return d.groups.map((g) => {
    const t = { group: g.group }
    const { at, chip } = ui.of('group', g.group)
    return (
      <article key={g.group} aria-label={`Security group ${g.group}`} className={`space-y-2 p-4 ${card}`} data-testid="fw-group" data-group={g.group}>
        <div className="flex flex-wrap items-start gap-x-3 gap-y-2">
          <div className="min-w-0 flex-1 basis-40">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              {ui.menu(`Security group ${g.group}: actions`, ui.edit('group', t, { reason: g.rules?.length ? 'Remove its rules first' : g.used_by.length ? 'Still used' : null }), at)}
              <h3 className="font-mono font-semibold">{g.group}</h3>
              <Why id={at ?? undefined} chip={chip} />
            </div>
            {g.comment && <p className={`text-sm ${muted}`}>{g.comment}</p>}
          </div>
          {ui.button('Add rule', { op: 'rule_add', ...t }, { id: `fw-add-rule-${g.group}`, testid: 'fw-add-rule', part: g.rules, at })}
        </div>
        <UsedBy g={g} d={d} guests={guests} old={old} nameOf={nameOf} />
        <RulesTable rules={g.rules} label={`Rules of security group ${g.group}`} empty="This group has no rules." inactiveOnly={inactiveOnly}
          why={partWhy(errors, `cluster.groups/${g.group}`)} statusOf={(r) => now(groupRuleStatus(r, g, d, nameOf))}
          menuOf={(r, i) => ui.ruleMenu(r, i, { rules: g.rules, t, at, label: `Rule ${r.pos} of ${g.group}: actions`, fixed: r.iface ? 'It has an interface' : ['in', 'out'].includes(r.type) ? null : 'Only for a rule in or out' })} />
      </article>
    )
  })
}

const setOptions = (options) => optionRows(options).rows.filter((o) => o.set)

function Nodes({ d, errors, inactiveOnly, now }) {
  if (!d.nodes) return <NotRead what="The nodes" why={partWhy(errors, 'nodes')} />
  if (!d.nodes.length) return <Empty>This cluster has no nodes.</Empty>
  const word = (n, k) => (n.services?.[k] ? n.services[k] : <Unknown />)
  return (
    <>
      <Table label="Nodes" testid="fw-nodes" heads={['Node', 'Online', 'Firewall', 'pve-firewall', 'proxmox-firewall', 'Options set in Proxmox', 'Rules (on / total)']}>
        {d.nodes.map((n) => (
          <tr key={n.node} data-testid="fw-node" data-node={n.node}>
            <th scope="row" className={`${td} text-left font-normal`}><NodeLink node={n.node} /></th>
            <td className={td}>{n.online ? 'Yes' : 'No'}</td>
            <td className={td}>{option(n.options, 'enable')?.text ?? <Unknown />}</td>
            <td className={`${td} ${mono}`}>{word(n, 'pve_firewall')}</td>
            <td className={`${td} ${mono}`}>{word(n, 'proxmox_firewall')}</td>
            <td className={td}>{!n.options ? <Unknown /> : setOptions(n.options).length ? setOptions(n.options).map((o) => <span key={o.key} className="block">{o.label}: <span className={mono}>{o.text}</span></span>) : <span className={muted}>None, all defaults</span>}</td>
            <td className={td}><Count rules={ruleCount(n.rules)} note={unsureNote(ruleCount(n.rules))} /></td>
          </tr>
        ))}
      </Table>
      {d.nodes.filter((n) => n.rules === null || n.rules.length).map((n) => (
        <div key={n.node} className="space-y-1.5" data-testid="fw-node-rules" data-node={n.node}>
          <h3 className="text-sm font-semibold">Rules of <NodeLink node={n.node} /></h3>
          <RulesTable rules={n.rules} label={`Rules of ${n.node}`} empty="" inactiveOnly={inactiveOnly} why={partWhy(errors, 'node.rules', n.node)} statusOf={(r) => now(nodeRuleStatus(r, n, errors))} />
        </div>
      ))}
    </>
  )
}

function Guests({ d, q, clusterEnabled, errors, nameOf, old }) {
  if (!q.data) return <NoData q={q} what="The firewall of the guests" />
  const rows = q.data.guests
  if (!rows) return <NotRead what="The guests" why={partWhy(errors, 'guests')} />
  if (!rows.length) return <Empty>This cluster has no guests.</Empty>
  return (
    <Table label="Guests" testid="fw-guests" heads={['Guest', 'Node', 'State', 'Guest firewall', 'NICs', 'Rules (on / total)', 'Really filtering']}>
      {sortGuests(rows).map((g) => (
        <tr key={g.vmid} data-testid="fw-guest" data-vmid={g.vmid} data-state={g.state}>
          <th scope="row" className={`${td} text-left font-normal`}>
            <GuestLink vmid={g.vmid} name={g.name} />
            <span className={`block whitespace-nowrap text-xs ${muted}`}>{g.type === 'lxc' ? 'CT' : 'VM'} <span className={mono}>{g.vmid}</span>{g.template ? ' · template' : ''}</span>
          </th>
          <td className={td}><NodeLink node={g.node} /></td>
          <td className={td}>{g.status ? g.status[0].toUpperCase() + g.status.slice(1) : <Unknown />}</td>
          <td className={td}>{typeof g.enabled !== 'boolean' ? <Unknown /> : g.enabled ? 'On' : 'Off'}</td>
          <td className={`${td} whitespace-nowrap`}>{!g.nics ? <Unknown /> : !g.nics.length ? 'None' : g.nics.map((n) => <span key={n.key} className="block"><span className={mono}>{n.key}</span> flag {n.firewall ? 'on' : 'off'}</span>)}</td>
          <td className={td}><Count rules={g.rules == null ? null : { on: g.rules_on, total: g.rules }} /></td>
          <td className={`${td} min-w-[14rem]`}><Status status={dated(guestStatus(g, { clusterEnabled, errors, node: d.nodes?.find((n) => n.node === g.node), nameOf }), old ? 'the list of guests is old' : null)} /></td>
        </tr>
      ))}
    </Table>
  )
}

/** When an answer was asked for: the API reads the cluster's part of it then, or has it from its cache, so the later one is never older. */
const timed = (read) => async () => { const when = Date.now(); return { ...await read(), when } }
/** Who uses what first and the firewall after it, never the other way round: `withObjects`. Without the first the page still shows the second. */
async function readAll() {
  const objects = await getFirewallObjects().catch((error) => ({ error }))
  const d = await timed(getFirewall)()
  return { ...d, stale: d.stale || !!objects.stale, objects }
}
const SAME_TIME = 5_000  // ms: both are asked for together

/** What still reaches each node, now; with the firewall off everything does, and its state with the firewall on is in the dialog that turns it on.
 * `on`: is the cluster's firewall on, as the newest answer says. `why`: why it is not known whether what was read still holds, null when there is no reason. */
function Access({ q, on, why }) {
  if (!q.data) return <NoData q={q} what="What still reaches the nodes" after="Nothing is known about it now." reading="Reading what still reaches the nodes…" />
  const { live, enabled, errors = [] } = q.data
  if (on != null && enabled != null && on !== enabled) {
    return <Notice tone="warn" testid="fw-doors-older">What still reaches the nodes was read when the cluster firewall was {enabled ? 'on' : 'off'}. It is {on ? 'on' : 'off'} now. Reload the page.</Notice>
  }
  const time = q.data.at ? formatTimestamp(q.data.at) : null
  const old = olderText(q, time)
  return (
    <>
      <Freshness q={q} time={time} />
      {why && !old && <Notice tone="warn" testid="fw-doors-unsure">{why}</Notice>}
      {live ? <DoorsTable rows={live} old={!!(old || why)} /> : <NotRead what="What still reaches the nodes" why={errors[0] ? partWhy(errors, errors[0].scope) : ''} />}
    </>
  )
}

export default function FirewallTab() {
  const fleet = useOutletContext()
  const cid = currentCluster()
  const key = clusterKey()
  const { saving, unknown } = useWrites(key)
  const all = usePolling(() => reading(key, readAll), [cid], IS_LIVE ? 30_000 : null)
  // who uses what is read from every guest, which can take a while: until then the page shows the firewall alone
  const whole = useRef(false)
  whole.current = !!all.data
  const first = useAsync(() => (whole.current ? Promise.resolve(null) : reading(key, timed(getFirewall))), [cid])
  // what `first` read stays until `all` has something, also when `all` fails
  const q = !all.data && (first.data || (first.error && !all.error)) ? { ...first, lastError: all.error ?? first.refreshError ?? first.error } : all
  const gq = usePolling(timed(getFirewallGuests), [cid], IS_LIVE ? 60_000 : null)
  // the API asks Proxmox about 200 times for this one, so it is not asked again and again: after a change through Overvisor, and when the rest shows another one
  const dq = usePolling(getFirewallDoors, [cid], null)
  const mark = useRef(null)
  const sign = q.data ? changeSign(q.data) : null
  useEffect(() => {
    if (mark.current?.cid === cid && sign && mark.current.sign !== sign) invalidate()
    if (sign) mark.current = { cid, sign }
  }, [cid, sign])
  const watch = useWatch(cid)
  const view = viewOf(watch)
  const [inactiveOnly, setInactiveOnly] = useState(false)
  const nameOf = useMemo(() => {
    const m = new Map([...(fleet?.data?.guests ?? []), ...(gq.data?.guests ?? [])].map((g) => [g.vmid, g.name]))
    return (vmid) => m.get(vmid) ?? undefined
  }, [fleet?.data?.guests, gq.data])
  const gate = useWriteGate()
  const [target, setTarget] = useState(null)
  useEffect(() => () => setTarget(null), [key])
  const pending = !!q.data && !q.data.objects && !all.error
  const failure = q.data?.objects?.error ?? all.error
  const read = useMemo(() => q.data && withObjects(q.data, failure ? null : q.data.objects ?? null, {
    reason: `${q.data.objects ? 'Who uses the security groups, aliases and IP sets could not be read' : 'The firewall of this cluster could not be read again'}${failure ? `: ${failure.message ?? failure}` : ''}.`, fix: 'Reload the page.',
  }), [q.data, failure])
  // the name that turning the firewall on or off asks for
  const clusterName = dq.data?.name ?? fleet?.data?.status?.find((s) => s.type === 'cluster')?.name ?? null
  const d = useMemo(() => read && { ...read, name: clusterName, doors: dq.data ?? null }, [read, clusterName, dq.data])
  if (!d) return <NoData q={q} what="The firewall of this cluster" />
  const errors = mergeErrors(d.errors, d.objects?.errors, gq.data?.errors)
  // Somebody switched the cluster firewall between the two answers. The older one then says nothing about now: normally the guests' (60 s),
  // but this one when its refresh failed.
  const disagree = answersDisagree(d, gq.data)
  const old = disagree && gq.data.when - d.when > SAME_TIME
  const clusterEnabled = old ? !d.cluster.enabled : d.cluster.enabled
  const now = (status) => (old ? outdated(clusterEnabled) : status)
  const clusterStatusOf = (r) => now(clusterRuleStatus(r, d.nodes, errors))
  const statuses = [
    ...(d.cluster.rules ?? []).map(clusterStatusOf), ...(d.groups ?? []).flatMap((g) => (g.rules ?? []).map((r) => now(groupRuleStatus(r, g, d, nameOf)))),
    ...(d.nodes ?? []).flatMap((n) => (n.rules ?? []).map((r) => now(nodeRuleStatus(r, n, errors)))),
  ]
  const inactive = statuses.filter(isInactive).length
  const time = d.at ? formatTimestamp(d.at) : null
  const guestsTime = gq.data?.at ? formatTimestamp(gq.data.at) : null
  const guestsOld = olderText(gq, guestsTime)
  const after = unsure(unknown, d, target?.seen)
  const checking = watch.watch && RUNNING.includes(watch.watch.state)
    ? [{ reason: `Overvisor is still checking the last change (${watch.watch.what}).`, fix: 'Wait until it has ended, or turn the cluster\'s firewall off.' }] : []
  const standing = [...checking, ...(pending ? [] : blockedBy(d, gate, 'cluster'))]
  const reasons = [...after.page, ...standing]
  // the cluster's own rules, policy and firewall go by what /doors says; turning it off needs none of that
  const doorsPending = !dq.data && !dq.error
  const ownStanding = [...checking, ...(doorsPending ? [] : blockedBy(dq.data ?? { writable: false, write_blocked: { reason: `What still reaches the nodes could not be read: ${dq.error?.message ?? dq.error}.`, fix: 'Reload the page.' } }, gate, 'cluster'))]
  const ownReasons = [...after.page, ...ownStanding]
  const offStanding = gate.allowed ? [] : [{ reason: gate.reason, fix: null }]
  const same = !pending && !doorsPending && JSON.stringify(reasons) === JSON.stringify(ownReasons) // then once is enough
  const ownAt = same ? BLOCKED : CLUSTER_BLOCKED
  const ownOff = doorsPending || ownReasons.length > 0
  const open = (t) => () => setTarget({ ...t, seen: d })
  const ui = {
    ...controls({ off: pending || reasons.length ? BLOCKED : null, open }),
    /** One object: the chip when it cannot be changed, and that chip's id for its controls. */
    of(kind, name) {
      const chip = d.objects?.writable === true ? objectChip(d.known[kind].get(name)) : null
      return { chip, at: chip && chipId(kind, name) }
    },
  }
  const { menu, button, edit, addEntry } = ui
  const own = controls({ off: ownOff ? ownAt : null, open })
  const onNow = d.cluster.enabled
  // Turning it off is the way out, so an outcome that is not known does not stand in its way: it can only be made once. While it is not known whether the firewall
  // is on, that is what the menu offers.
  const off = onNow || clusterEnabled || after.page.length > 0
  const clusterMenu = controls({ off: offStanding.length ? ownAt : null, open }).menu('Cluster: actions', [
    { id: 'policy', label: 'Change policy in…', testid: 'fw-do-policy', onSelect: open({ op: 'cluster_options' }), reason: ownOff ? 'Read only, see the reason on the page' : d.cluster.options ? null : 'Its options could not be read' },
    { separator: true },
    { id: 'enable', label: off ? 'Turn off…' : 'Turn on…', testid: 'fw-do-enable', danger: true, onSelect: open({ op: 'enable', on: !off }), reason: !off && ownOff ? 'Read only, see the reason on the page' : d.cluster.options ? null : 'Its options could not be read' },
  ])
  const turnsOff = target?.op === 'enable' && !target.on
  const standingOf = (t) => (t.op === 'enable' && !t.on ? offStanding : t.cluster || /^(cluster_options|enable)$/.test(t.op) ? ownStanding : standing)
  const said = pending ? <p id={BLOCKED} role="status" className={`text-sm ${muted}`} data-testid="fw-pending">Reading who uses the security groups, aliases and IP sets…</p> : reasons.length > 0 && <Blocked reasons={reasons} />
  const listed = (kind) => ({
    usedOf: (x) => <Uses o={d.known[kind].get(x.name)} named={namedBy(d, kind, x.name)} reading={pending} />,
    chipOf: (x) => { const { at, chip } = ui.of(kind, x.name); return <Why id={at ?? undefined} chip={chip} /> },
  })
  const itself = (status) => (status && !old ? <span data-testid="fw-itself" className="mt-0.5 block max-w-[20rem] font-normal"><Status status={status} /></span> : null)
  const used = (kind, name) => (d.known[kind].get(name)?.uses.guests.length || d.known[kind].get(name)?.uses.rules.some((u) => ['cluster', 'node'].includes(u.level)) || namedBy(d, kind, name).by.length ? 'Still used' : null)
  return (
    <div className="space-y-6" data-testid="fw-tab">
      <div className="space-y-3">
        <Freshness q={q} time={time} />
        <Unread errors={errors} nameOf={nameOf} />
        {!clusterEnabled && !after.page.length && anyRule(d, gq.data) && <Notice tone="warn" testid="fw-cluster-off">The cluster firewall is off. No rule on this page filters anything.</Notice>}
        {old && <Notice tone="warn" testid="fw-older">The cluster, its groups and its nodes on this page are older than the list of guests: the cluster firewall was {clusterEnabled ? 'off' : 'on'} when they were read, and is {clusterEnabled ? 'on' : 'off'} now.</Notice>}
      </div>
      {same ? said : doorsPending ? <p id={CLUSTER_BLOCKED} role="status" className={`text-sm ${muted}`} data-testid="fw-doors-pending">Reading what still reaches the nodes…</p> : ownReasons.length > 0 && <Blocked id={CLUSTER_BLOCKED} reasons={ownReasons} />}
      <Section id="fw-levels-h" title="Levels">
        <WatchHere view={view} section="levels" />
        <Levels menu={clusterMenu} rows={levelRows(d, gq.data ?? null, gq.error ? `could not be read: ${gq.error.message ?? gq.error}` : undefined, old, guestsOld)} />
      </Section>
      <Section id="fw-access" title="Access to nodes"><Access q={dq} on={clusterEnabled} why={view?.silent ? 'Overvisor does not answer, so it is not known whether this still holds.' : after.page.length ? 'This is from before a change of which it is not known whether it was saved.' : null} /></Section>
      <InactiveToggle on={inactiveOnly} onChange={setInactiveOnly} count={inactive} />
      <Section id="fw-cluster-rules" title="Cluster rules (nodes)" aside={own.button('Add rule', { op: 'rule_add', cluster: true }, { id: 'fw-add-cluster-rule', part: d.cluster.rules })}>
        <WatchHere view={view} section="rules" />
        <RulesTable rules={d.cluster.rules} label="Cluster rules" empty="No cluster rules are configured." inactiveOnly={inactiveOnly} why={partWhy(errors, 'cluster.rules')}
          statusOf={clusterStatusOf} menuOf={(r, i) => own.ruleMenu(r, i, { rules: d.cluster.rules, t: { cluster: true }, label: `Rule ${r.pos} of the cluster: actions`,
            fixed: r.iface ? 'It has an interface' : ['in', 'out', 'group'].includes(r.type) ? null : 'Overvisor does not change this type' })} />
      </Section>
      {!same && said}
      <Section id="fw-groups" title="Security groups" aside={button('Add security group', { op: 'group_add' }, { id: 'fw-add-group', part: d.groups })}>
        <WatchHere view={view} section="groups" />
        <Groups d={d} guests={disagree ? null : gq.data?.guests} old={old} errors={errors} inactiveOnly={inactiveOnly} nameOf={nameOf} now={now} ui={ui} />
      </Section>
      <Section id="fw-alias-list" title="Aliases" aside={button('Add alias', { op: 'alias_add' }, { id: 'fw-add-alias', part: d.aliases })}>
        <WatchHere view={view} section="aliases" />
        <Aliases aliases={d.aliases} why={partWhy(errors, 'cluster.aliases')} empty="No aliases are configured." {...listed('alias')} stateOf={(a) => itself(aliasStatus(d.nodes, a.name))}
          labelOf={(a) => { const by = reservedBy(d.ipsets, a.name, 'dc'); return by.length ? `${RESERVED}: ${by.join(', ')} ${by.length > 1 ? 'name' : 'names'} it` : null }}
          menuOf={(a) => menu(`Alias ${a.name}: actions`, edit('alias', { name: a.name }, { reason: reservedBy(d.ipsets, a.name, 'dc').length ? RESERVED : used('alias', a.name) }), ui.of('alias', a.name).at)} />
      </Section>
      <Section id="fw-ipset-list" title="IP sets" aside={button('Add IP set', { op: 'ipset_add' }, { id: 'fw-add-ipset', part: d.ipsets })}>
        <WatchHere view={view} section="ipsets" />
        <IpSets sets={d.ipsets} why={partWhy(errors, 'cluster.ipsets')} whyOf={(name) => partWhy(errors, `cluster.ipsets/${name}`)} empty="No IP sets are configured." {...listed('ipset')}
          stateOf={(s) => itself(blacklistStatus(d.nodes, s.name))} entryStatusOf={(s, e, own) => (old ? own : blocking(own, blocksOn(d.nodes, (f) => f.level === 'cluster' && f.ipset === s.name && f.of === e.cidr), { errors: e.errors, also: d.nodes?.some((n) => n.backend === 'iptables') ? ['skipped on the nodes with iptables'] : [] }))}
          labelOf={(s) => (reservedNic(s.name) ? RESERVED : null)}
          menuOf={(s) => menu(`IP set ${s.name}: actions`, edit('ipset', { name: s.name },
            { more: [addEntry(s, reservedNic(s.name) && RESERVED)], reason: reservedNic(s.name) ? RESERVED : s.entries?.length ? 'Remove its entries first' : used('ipset', s.name) }), ui.of('ipset', s.name).at)}
          entryMenuOf={(s, e) => menu(`Entry ${e.cidr} of ${s.name}: actions`, edit('entry', { name: s.name, cidr: e.cidr }, { reason: reservedNic(s.name) && RESERVED, fixed: reservedNic(s.name) && RESERVED }), ui.of('ipset', s.name).at)} />
      </Section>
      <Section id="fw-node-list" title="Nodes"><Nodes d={d} errors={errors} inactiveOnly={inactiveOnly} now={now} /></Section>
      <Section id="fw-guest-list" title="Guests" sub={gq.data?.guests ? plural(gq.data.guests.length, 'guest') : null}>
        {gq.data && <Freshness q={gq} time={guestsTime} />}
        {disagree && !old && <Notice tone="warn" testid="fw-guests-older">This list is older than the rest of the page: the cluster firewall was {clusterEnabled ? 'off' : 'on'} when it was read, and is {clusterEnabled ? 'on' : 'off'} now. Whether a guest filters now is not known until the list is read again.</Notice>}
        <Guests d={d} q={gq} clusterEnabled={clusterEnabled} errors={errors} nameOf={nameOf} old={!!guestsOld} />
      </Section>
      {time && <p className={`text-xs ${muted}`} data-testid="fw-asof">As read from Proxmox at {time}.</p>}
      {target && <ChangeDialog target={target} d={turnsOff && (after.page.length || clusterEnabled !== onNow) ? { ...d, unsure: true } : d} site={clusterSite(cid)} view={view} readOnly={[...(turnsOff ? [] : after.dialog), ...standingOf(target)]} saving={saving} clusterEnabled={clusterEnabled} addButton={addButton(target)} onClose={() => setTarget(null)} />}
    </div>
  )
}
