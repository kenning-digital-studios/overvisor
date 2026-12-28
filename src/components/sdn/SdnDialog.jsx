// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: a change of a zone, a VNet or a subnet, for the one dialog that stages a change (net/WriteDialog.jsx).
import { sdnWriter } from '../../data'
import { currentCluster } from '../../lib/cluster'
import { KINDS, factsOf, keepsText, planOf } from '../../lib/sdnforms'
import { mono } from '../fw/parts'
import { muted } from '../ui'
import WriteDialog from '../net/WriteDialog'
import SdnForm from './SdnForm'

const TITLE = { create: 'New', change: 'Edit', delete: 'Delete' }
const ROWS = { zone: 'zones', vnet: 'vnets' }
const FIELDS = ['id', 'type', 'zone', 'vnet', 'bridge', 'tag', 'vlan_protocol', 'peers', 'nodes', 'mtu', 'alias', 'vlanaware', 'isolate_ports', 'cidr', 'gateway', 'snat']

/** @param {{ target: import('../../lib/sdnforms').Target, d: any, blocked: string|null, onClose: () => void }} p d: the SDN as last read; blocked: why nothing can be changed now */
export default function SdnDialog({ target, d, blocked, onClose }) {
  const { op, kind, id, vnet } = target
  const stateOf = (s) => (kind === 'subnet' ? s?.vnets?.find((v) => v.vnet === vnet)?.subnets?.find((x) => x.cidr === id) : s?.[ROWS[kind]]?.find((x) => x[kind] === id))?.state ?? null
  const subject = {
    op, type: kind, scope: `sdn/${currentCluster()}`, of: 'The SDN of this cluster', look: 'Look at the staged changes of SDN.', what: (name) => `${KINDS[kind]} ${name ?? ''}`.trim(), two: null, changed: {},
    title: <>{TITLE[op]} {KINDS[kind]}{op !== 'create' && <> <span className="font-mono">{id}</span></>}{op !== 'create' && kind === 'subnet' && <> of VNet <span className="font-mono">{vnet}</span></>}</>,
    back: '[data-testid=sdn-tab-menu]',
    plan: (s, edits) => planOf(target, s, edits), digest: (s) => s?.edit?.digest, staged: (s) => stateOf(s) !== null, facts: (before, after) => factsOf(kind, before, after), fields: FIELDS,
    form: (s, at) => <SdnForm kind={kind} create={op === 'create'} d={s} {...at} />,
    more: (answer) => { const keeps = op !== 'delete' && keepsText(kind, answer.keeps); return keeps && <p data-testid="sdn-keeps"><span className={muted}>Stays as it is:</span> <span className={mono}>{keeps}</span></p> },
    ask: (body) => sdnWriter().then((w) => w.check(body)),
    send: (body, plan) => sdnWriter().then((w) => w.write(op, kind, plan.at, body)),
  }
  return <WriteDialog subject={subject} source={d} blocked={blocked} onClose={onClose} />
}
