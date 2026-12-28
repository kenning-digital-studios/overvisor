// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: the change of a node's network, for the one dialog that stages a change (WriteDialog.jsx): a new VLAN, bridge or bond, a change, a deletion.
import { networkWriter } from '../../data'
import { KINDS, facts, planOf } from '../../lib/netforms'
import ChangeForm from './ChangeForm'
import WriteDialog from './WriteDialog'

export const TWO_PEOPLE = 'Proxmox has no check for two people at once: what somebody else stages in the same moment can be lost.'
const TITLE = { create: 'New', change: 'Edit', delete: 'Delete' }

/** @param {{ target: import('../../lib/netforms').Target, n: any, blocked: string|null, onClose: () => void }} p n: the node as last read; blocked: why nothing can be changed now */
export default function ChangeDialog({ target, n: latest, blocked, onClose }) {
  const { node, op, type, iface } = target
  const own = (n) => (iface ? n?.interfaces.find((i) => i.iface === iface) : null)
  const subject = {
    op, type, scope: node, of: `The network of ${node}`, look: `Look at the staged changes of ${node}.`, what: (name) => `${name ?? 'the change'} on ${node}`, two: TWO_PEOPLE, changed: { node },
    title: <>{TITLE[op]} {op === 'create' ? KINDS[type] : <span className="font-mono">{iface}</span>} on <span className="font-mono">{node}</span></>,
    back: `[data-testid=net-node][data-node="${node}"] button`,
    plan: (n, edits) => planOf(target, n, edits), digest: (n) => n?.edit?.digest, staged: (n) => !!own(n)?.staged, facts,
    form: (n, at) => <ChangeForm type={type} create={op === 'create'} {...at} n={n} own={own(n)} />,
    ask: (body) => networkWriter().then((w) => w.check(node, body)),
    send: (body) => networkWriter().then((w) => w.write(node, op, op === 'create' ? null : iface, body)),
  }
  return <WriteDialog subject={subject} source={latest} blocked={blocked} onClose={onClose} />
}
