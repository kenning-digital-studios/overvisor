// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: the Firewall tab of a guest (VM or container): does it filter and if not why, options, NICs, rules, and the guest's own
// aliases and IP sets, from GET /vms/{node}/{vmid}/firewall. Phase 2: the options, rules, aliases and IP sets can be changed, each through
// ChangeDialog. When the API says that this guest cannot be changed (`writable`), the controls are off and one row says why.
import { useEffect, useState } from 'react'
import { IS_LIVE, getVmFirewall } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { BACKENDS, UNKNOWN, blocking, blocksOn, guestRuleStatus, guestStatus, isInactive, partWhy } from '../../lib/firewall'
import { blockedBy, reservedBy, reservedNic } from '../../lib/fwforms'
import { guestSite } from '../../lib/fwsite'
import { guestKey, reading, unsure, useWrites } from '../../lib/fwunsure'
import { Link } from '../../lib/router'
import { formatTimestamp } from '../../lib/time'
import { usePolling } from '../../lib/usePolling'
import { useWriteGate } from '../Gated'
import { card, muted } from '../ui'
import ChangeDialog from './ChangeDialog'
import { BLOCKED, Blocked, RESERVED, addButton, controls } from './Controls'
import { Aliases, IpSets, Nics, Options } from './Lists'
import { Chip, Freshness, InactiveToggle, NoData, NodeLink, Section, Status, Unread, link, mono } from './parts'
import RulesTable from './RulesTable'

const Fact = ({ label, children }) => <div className="min-w-0"><dt className={`text-xs uppercase ${muted}`}>{label}</dt><dd className="mt-0.5 break-words text-sm">{children}</dd></div>
/** The groups this guest's rules name. The Network page has the rules of those that exist, and of none when their list was not read. */
function GroupsNamed({ names, rules, errors }) {
  const missing = (g) => rules?.some((r) => r.type === 'group' && r.action === g && r.why.includes('group_missing'))
  const read = !errors.some((e) => e.scope === 'cluster.groups')
  return names.map((g) => (
    <span key={g} className="block" data-group={g}>
      {missing(g) ? <><span className={mono}>{g}</span> <Chip status={{ tone: 'warn', label: 'Not configured' }} /></>
        : read ? <Link to="/network" className={`underline ${mono} ${link}`}>{g}</Link> : <><span className={mono}>{g}</span> <Chip status={{ tone: 'unknown', label: UNKNOWN }} /></>}
    </span>
  ))
}

/** @param {{ vm: { vmid: number, name: string, node: string, status: string, kind?: string }, lack?: string|null }} p `lack`: what the person's Proxmox account lacks; an open dialog stays as it is */
export default function GuestFirewall({ vm, lack = null }) {
  const { vmid, node, name } = vm
  const key = guestKey(vmid)
  const { saving, unknown } = useWrites(key)
  const q = usePolling(() => reading(key, () => getVmFirewall(node, vmid)), [currentCluster(), node, vmid], IS_LIVE ? 30_000 : null)
  const gate = useWriteGate()
  const [inactiveOnly, setInactiveOnly] = useState(false)
  const [target, setTarget] = useState(null)
  // the page stays when another guest is opened: a dialog that was open must not come back with the first one
  useEffect(() => () => setTarget(null), [key, node])
  const d = q.data
  if (!d) return <NoData q={q} what={`The firewall of ${name}`} />
  const nameOf = () => name
  const errors = d.errors ?? []
  const why = (scope) => partWhy(errors, scope, null, vmid, nameOf)
  const statusOf = (r) => guestRuleStatus(r, { node, vmid, nics: d.nics, verified: d.verified, backend: d.node_backend, errors, fault: d.state_detail, faults: d.faults, nameOf })
  const inactive = (d.rules ?? []).filter((r) => isInactive(statusOf(r))).length
  const time = d.at ? formatTimestamp(d.at) : null

  const after = unsure(unknown, d, target?.seen)
  const standing = blockedBy(d, gate)
  const reasons = [...after.page, ...standing, ...(lack ? [{ reason: lack, fix: null }] : [])]
  const off = reasons.length > 0
  const open = (t) => () => setTarget({ ...t, vmid, node, seen: d })
  const { button, menu, ruleMenu, edit, addEntry } = controls({ off: off ? BLOCKED : null, open, why: lack ?? undefined })
  const bare = d.nics?.length > 0 && !d.nics.some((n) => n.firewall)
  return (
    <div className="space-y-6" data-testid="vm-firewall">
      <div className="space-y-3">
        <Freshness q={q} time={time} />
        <Unread errors={errors} nameOf={nameOf} />
        <section aria-label="Firewall status" className={`px-4 py-3 ${card}`} data-testid="fw-guest-status">
          <dl className="grid grid-cols-2 gap-x-5 gap-y-3 md:grid-cols-4">
            <Fact label="Really filtering"><Status wrap status={guestStatus({ ...d, vmid, node, status: vm.status }, { clusterEnabled: d.cluster_enabled, errors, nameOf })} /></Fact>
            <Fact label="Guest firewall">{typeof d.enabled !== 'boolean' ? 'Unknown' : d.enabled ? 'On' : 'Off'}</Fact>
            <Fact label="Cluster firewall">{typeof d.cluster_enabled !== 'boolean' ? 'Unknown' : d.cluster_enabled ? 'On' : 'Off'} · <Link to="/network" className={`underline ${link}`}>Network page</Link></Fact>
            <Fact label="Backend">{d.node_backend ? BACKENDS[d.node_backend] : 'Unknown'} on <NodeLink node={node} /></Fact>
            {d.groups?.length > 0 && <Fact label="Security groups"><span data-testid="fw-groups-named"><GroupsNamed names={d.groups} rules={d.rules} errors={errors} /></span></Fact>}
          </dl>
        </section>
        {off && <Blocked reasons={reasons} />}
      </div>
      <Section id="fw-guest-rules" title="Rules"
        aside={<>{d.rules?.length > 0 && <InactiveToggle on={inactiveOnly} onChange={setInactiveOnly} count={inactive} />}{button('Add rule', { op: 'rule_add' }, { id: 'fw-add-rule', part: d.rules })}</>}>
        <RulesTable rules={d.rules} label={`Rules of ${name}`} empty="No firewall rules are configured for this guest." inactiveOnly={inactiveOnly} why={why('guest.rules')} statusOf={statusOf} menuOf={(r, i) => ruleMenu(r, i, { rules: d.rules, fixed: ['in', 'out', 'group'].includes(r.type) ? null : 'Not a type of rule that a guest can have' })} />
      </Section>
      <Section id="fw-guest-nics" title="NICs" sub={bare ? <Status status={{ tone: 'warn', label: 'No NIC has the firewall flag', why: [] }} /> : null}
        aside={vm.kind !== 'ct' && <Link to={`/guests/${vmid}/hardware`} className={`text-sm underline ${link}`} data-testid="fw-nics-hardware">Hardware tab</Link>}>
        <Nics nics={d.nics} why={why('guest.config')} />
      </Section>
      <Section id="fw-guest-options" title="Options" aside={button('Edit options', { op: 'options' }, { id: 'fw-edit-options', part: d.options, add: false })}>
        <Options options={d.options} why={why('guest.options')} />
      </Section>
      <Section id="fw-guest-aliases" title="Aliases of this guest" aside={button('Add alias', { op: 'alias_add' }, { id: 'fw-add-alias', part: d.aliases })}>
        <Aliases aliases={d.aliases} why={why('guest.aliases')} empty="No aliases are configured for this guest."
          labelOf={(a) => { const by = reservedBy(d.ipsets, a.name); return by.length ? `${RESERVED}: ${by.join(', ')} ${by.length > 1 ? 'name' : 'names'} it` : null }}
          menuOf={(a) => menu(`Alias ${a.name}: actions`, edit('alias', { name: a.name }, { reason: reservedBy(d.ipsets, a.name).length ? RESERVED : null }))} />
      </Section>
      <Section id="fw-guest-ipsets" title="IP sets of this guest" aside={button('Add IP set', { op: 'ipset_add' }, { id: 'fw-add-ipset', part: d.ipsets })}>
        <IpSets sets={d.ipsets} why={why('guest.ipsets')} whyOf={(s) => why(`guest.ipsets/${s}`)} empty="No IP sets are configured for this guest."
          entryStatusOf={(s, e, own) => blocking(own, blocksOn([{ node, faults: d.faults }], (f) => f.level === 'guest' && f.name === vmid && f.ipset === s.name && f.of === e.cidr), { errors: e.errors })}
          labelOf={(s) => (reservedNic(s.name) ? `${RESERVED}: it limits the addresses ${reservedNic(s.name)} may send from` : null)}
          menuOf={(s) => menu(`IP set ${s.name}: actions`, edit('ipset', { name: s.name },
            { more: [addEntry(s, reservedNic(s.name) && RESERVED)], reason: reservedNic(s.name) ? RESERVED : s.entries?.length ? 'Remove its entries first' : null }))}
          entryMenuOf={(s, e) => menu(`Entry ${e.cidr} of ${s.name}: actions`, edit('entry', { name: s.name, cidr: e.cidr }, { reason: reservedNic(s.name) && RESERVED, fixed: reservedNic(s.name) && RESERVED }))} />
      </Section>
      {time && <p className={`text-xs ${muted}`} data-testid="fw-asof">As read from Proxmox at {time}.</p>}
      {target && target.vmid === vmid && target.node === node && <ChangeDialog target={target} d={d} site={guestSite(vm)} readOnly={[...after.dialog, ...standing]} saving={saving} addButton={addButton(target)} onClose={() => setTarget(null)} />}
    </div>
  )
}
