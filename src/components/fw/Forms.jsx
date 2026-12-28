// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2: the form of each firewall dialog. `form`: the values of planOf (src/lib/fwforms.js); `set(field, value)` keeps one edit.
// How long a comment may be is the API's to say: it counts characters, where `maxLength` counts UTF-16 units and would cut some short.
import { getFirewall } from '../../data'
import { ACTIONS, LOG_LEVELS, OPTIONS, POLICY, PROTOCOLS, defaultText, ruleFields } from '../../lib/fwforms'
import { TYPES, partWhy } from '../../lib/firewall'
import { useAsync } from '../../lib/useAsync'
import { Address, Check, Choice, Row, Text } from './fields'
import { Notice, mono } from './parts'

/** What a list says that could not be read, so that nobody takes a short menu for the whole one. */
const Unlisted = ({ what, why }) => <Notice tone="warn" testid="fw-choices-unread">{what} could not be read{why ? `: ${why}` : ''}.</Notice>

/** @param {import('../../lib/fwsite').Site} site */
function useChoices(site) {
  const q = useAsync(() => site.choices(), site.id)
  const why = q.error ? String(q.error.message ?? q.error) : null
  return { macros: q.data?.macros ?? null, refs: q.data?.refs ?? null, loading: q.loading && !q.data, why }
}

export function OptionsForm({ form, set, errors }) {
  return (
    <>
      {OPTIONS.map(({ key, label, values }) => (
        <Choice key={key} label={label} value={form[key]} onChange={(v) => set(key, v)} error={errors[key]} testid={`fw-opt-${key}`}
          options={[['', defaultText(key)], ...(values ?? [['on', 'On'], ['off', 'Off']])]} />
      ))}
    </>
  )
}

/** `policy_in` of the cluster, and nothing else: Overvisor changes no other option of it. */
export const PolicyForm = ({ form, set, errors }) => (
  <Choice label="Policy in" value={form.policy_in} onChange={(v) => set('policy_in', v)} error={errors.policy_in} testid="fw-opt-policy_in" options={[['', defaultText('policy_in')], ...POLICY]} />
)

/** `owner` (ruleOwner): a rule of a guest; of a security group: that one is in or out and has no interface; or the cluster's own, which can name a group. */
export function RuleForm({ form, set, errors, d, site, owner, icmpType }) {
  const { macros, refs, loading, why } = useChoices(site)
  const asked = useAsync(() => (owner ? Promise.resolve(null) : getFirewall()), site.id)
  const cluster = owner ? { data: d, error: null } : asked // the page has read the cluster already
  const groups = cluster.data?.groups ?? null
  const has = (k) => ruleFields(form, owner).includes(k)
  const text = (k, label, more = {}) => has(k) && <Text label={label} value={form[k]} onChange={(v) => set(k, v)} error={errors[k]} testid={`fw-f-${k}`} {...more} />
  const pick = (k, label, options, more = {}) => has(k) && <Choice label={label} value={form[k]} onChange={(v) => set(k, v)} options={options} error={errors[k]} testid={`fw-f-${k}`} {...more} />
  const address = (k, label) => has(k) && <Address label={label} any="Any" value={form[k]} onChange={(v) => set(k, v)} refs={refs} kinds={['alias', 'ipset']} error={errors[k]} testid={`fw-f-${k}`} />
  return (
    <>
      {pick('type', 'Type', ['in', 'out', ...(owner === true ? [] : ['group'])].map((t) => [t, TYPES[t]]))}
      <Check label="On" value={form.enable} onChange={(v) => set('enable', v)} error={errors.enable} testid="fw-f-enable" />
      {has('group') && (groups || !cluster.error
        ? pick('group', 'Security group', [...(form.group ? [] : [['', groups ? 'Choose…' : 'Reading the groups…']]), ...(groups ?? []).map((g) => g.group)])
        : text('group', 'Security group'))}
      {pick('action', 'Action', ACTIONS)}
      {pick('macro', 'Macro', [['', 'None'], ...(macros ?? []).map((m) => m.macro)])}
      {pick('proto', 'Protocol', [['', 'Any'], ...PROTOCOLS])}
      {icmpType && form.type !== 'group' && <Row label="ICMP type">{(a) => <output {...a} className={`block pt-1.5 ${mono}`} data-testid="fw-f-icmp">{icmpType} <span className="font-sans">(stays, cannot be changed here)</span></output>}</Row>}
      {address('source', 'Source')}
      {text('sport', 'Source port')}
      {address('dest', 'Destination')}
      {text('dport', 'Dest. port')}
      {pick('iface', 'Interface', [['', 'Any'], ...(d.nics ?? []).map((n) => n.key)])}
      {pick('log', 'Log', [['', 'Not set'], ...LOG_LEVELS])}
      {text('comment', 'Comment', { mono: false })}
      {has('group') && cluster.data && !groups && <Unlisted what="The security groups" why={partWhy(cluster.data.errors, 'cluster.groups').replace(/^could not be read: /, '')} />}
      {!has('group') && !loading && !macros && <Unlisted what="The macros" why={why} />}
      {!has('group') && !loading && !refs && <Unlisted what="The aliases and IP sets" why={why} />}
    </>
  )
}

export function MoveForm({ form, set, errors, rules, at }) {
  return <Choice label="New position" value={form.to} onChange={(v) => set('to', v)} error={errors.to} options={rules.map((_, i) => String(i)).filter((i) => i !== String(at.pos) || i === form.to)} testid="fw-f-to" />
}

export function NamedForm({ form, set, errors }) {
  return (
    <>
      {'name' in form && <Text label="Name" value={form.name} onChange={(v) => set('name', v)} error={errors.name} maxLength={64} testid="fw-f-name" />}
      {'cidr' in form && <Text label="Address" value={form.cidr} onChange={(v) => set('cidr', v)} error={errors.cidr} testid="fw-f-cidr" />}
      <Text label="Comment" value={form.comment} onChange={(v) => set('comment', v)} error={errors.comment} mono={false} testid="fw-f-comment" />
    </>
  )
}

export function EntryForm({ form, set, errors, site }) {
  const { refs, loading, why } = useChoices(site)
  return (
    <>
      {'cidr' in form && <Address label="Address" value={form.cidr} onChange={(v) => set('cidr', v)} refs={refs} kinds={['alias']} error={errors.cidr} testid="fw-f-cidr" />}
      <Choice label="Match" value={form.nomatch ? 'nomatch' : 'in'} onChange={(v) => set('nomatch', v === 'nomatch')} options={[['in', 'In the set'], ['nomatch', 'Excluded (nomatch)']]} error={errors.nomatch} testid="fw-f-nomatch" />
      <Text label="Comment" value={form.comment} onChange={(v) => set('comment', v)} error={errors.comment} mono={false} testid="fw-f-comment" />
      {'cidr' in form && !loading && !refs && <Unlisted what="The aliases" why={why} />}
    </>
  )
}
