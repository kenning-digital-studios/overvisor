// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 2: the fields of a zone, a VNet and a subnet. Controlled by SdnDialog.jsx.
import { useContext, useId } from 'react'
import { PROTOCOLS, TYPES, keysOf, labelOf, natted, tagged, vnetsFor, zonesFor } from '../../lib/sdnforms'
import { zoneTypeText } from '../../lib/sdn'
import { Check, Choice, Held, Text } from '../fw/fields'
import { mono } from '../fw/parts'
import { muted } from '../ui'

/** All nodes, or those that are ticked. "None ticked" is never "all". */
function Nodes({ limited, nodes, onLimit, onNodes, options, error }) {
  const id = useId()
  const held = useContext(Held)
  return (
    <>
      <Choice label="Nodes" value={limited ? 'some' : 'all'} onChange={(v) => onLimit(v === 'some')} options={[['all', 'All nodes'], ['some', 'Only these']]} error={error} testid="net-f-limited" />
      {limited && (
        <div role="group" aria-label="Only these nodes" className="sm:pl-[9.25rem]" data-testid="net-f-nodes">
          <ul className="flex flex-wrap gap-x-4 gap-y-1.5 text-sm">
            {options.map((n) => (
              <li key={n} className="flex items-center gap-2">
                <input id={`${id}-${n}`} type="checkbox" className="h-4 w-4 shrink-0" checked={nodes.includes(n)} aria-disabled={held || undefined}
                  onChange={(e) => { if (!held) onNodes(e.target.checked ? options.filter((x) => x === n || nodes.includes(x)) : nodes.filter((x) => x !== n)) }} />
                <label htmlFor={`${id}-${n}`} className={mono}>{n}</label>
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  )
}

const Fixed = ({ label, children }) => <div className="grid gap-1 sm:grid-cols-[9rem_minmax(0,1fr)]"><span className={`text-sm font-medium ${muted}`}>{label}</span><span className={`text-sm ${mono} [overflow-wrap:anywhere]`}>{children}</span></div>

/** @param {{ kind: import('../../lib/sdn').Kind, create: boolean, d: any, form: any, set: (k: string, v: any) => void, errors: Record<string, string> }} p */
export default function SdnForm({ kind, create, d, form: f, set, errors }) {
  const at = (k) => ({ label: labelOf(kind, k), value: f[k], onChange: (v) => set(k, v), error: errors[k], testid: `net-f-${k}` })
  const choose = (names) => [['', 'Choose…'], ...names.map((n) => [n, n])]
  if (kind === 'zone') {
    const has = (k) => keysOf('zone', f.type).includes(k)
    const nodes = [...new Set([...d.nodes.map((n) => n.node), ...f.nodes])]
    return (
      <>
        {create && <Text {...at('id')} maxLength={8} />}
        {create ? <Choice {...at('type')} options={TYPES.map((t) => [t, zoneTypeText(t)])} /> : <Fixed label="Type"><span className="font-sans">{zoneTypeText(f.type)}</span></Fixed>}
        {has('bridge') && <Text {...at('bridge')} maxLength={15} />}
        {has('tag') && <Text {...at('tag')} inputMode="numeric" maxLength={4} />}
        {has('vlan_protocol') && <Choice {...at('vlan_protocol')} options={[['', 'Default'], ...PROTOCOLS]} />}
        {has('peers') && <Text {...at('peers')} />}
        <Nodes limited={f.limited} nodes={f.nodes} onLimit={(v) => set('limited', v)} onNodes={(v) => set('nodes', v)} options={nodes} error={errors.nodes} />
        <Text {...at('mtu')} inputMode="numeric" maxLength={5} />
      </>
    )
  }
  if (kind === 'vnet') {
    return (
      <>
        {create && <Text {...at('id')} maxLength={8} />}
        {create ? <Choice {...at('zone')} options={choose(zonesFor(d))} /> : <Fixed label="Zone">{f.zone}</Fixed>}
        {tagged(d, f.zone) && <Text {...at('tag')} inputMode="numeric" maxLength={8} />}
        <Text {...at('alias')} mono={false} maxLength={256} />
        <Check {...at('vlanaware')} />
        <Check {...at('isolate_ports')} />
      </>
    )
  }
  return (
    <>
      {create ? <Choice {...at('vnet')} options={choose(vnetsFor(d))} /> : <Fixed label="VNet">{f.vnet}</Fixed>}
      {create ? <Text {...at('cidr')} maxLength={49} /> : <Fixed label="Network">{f.cidr}</Fixed>}
      <Text {...at('gateway')} maxLength={45} />
      {(natted(d, f.vnet) || f.snat) && <Check {...at('snat')} />}
    </>
  )
}
