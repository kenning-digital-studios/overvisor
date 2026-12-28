// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01 phase 2: the fields of a VLAN, a bridge, a bond and a network card. Controlled by ChangeDialog.jsx.
import { useContext, useId } from 'react'
import { HASHES, MODES, WITH_HASH, WITH_PRIMARY, pickable, rawDevices, valueLabel } from '../../lib/netforms'
import { Check, Choice, Held, Text } from '../fw/fields'
import { mono } from '../fw/parts'
import { muted } from '../ui'

/** The cards, bonds and VLANs to choose from; one that is busy says why and cannot be chosen. */
function Members({ label, value, onChange, options, error, testid }) {
  const id = useId()
  const held = useContext(Held)
  return (
    <div role="group" aria-labelledby={id} aria-describedby={error ? `${id}-e` : undefined} className="grid gap-1 sm:grid-cols-[9rem_minmax(0,1fr)]" data-testid={testid}>
      <span id={id} className={`pt-1.5 text-sm font-medium ${muted}`}>{label}</span>
      <div className="min-w-0 pt-1.5 text-sm">
        {!options.length && <span className={muted}>No network cards</span>}
        <ul className="space-y-1">
          {options.map((o) => {
            const off = held || !!o.why
            const said = o.why ?? o.note
            return (
              <li key={o.iface} className="flex items-start gap-2" data-iface={o.iface}>
                <input id={`${id}-${o.iface}`} type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 aria-disabled:opacity-50" checked={value.includes(o.iface)} aria-disabled={off || undefined} aria-describedby={said ? `${id}-${o.iface}-w` : undefined}
                  onChange={(e) => { if (!off) onChange(e.target.checked ? [...value, o.iface] : value.filter((x) => x !== o.iface)) }} />
                <span className="min-w-0"><label htmlFor={`${id}-${o.iface}`} className={mono}>{o.iface}</label>{said && <span id={`${id}-${o.iface}-w`} className={`ml-2 text-xs ${muted}`}>{said}</span>}</span>
              </li>
            )
          })}
        </ul>
        {error && <p id={`${id}-e`} data-testid="fw-field-error" className="mt-1 text-xs text-rose-800 dark:text-rose-300">{error}</p>}
      </div>
    </div>
  )
}

/** @param {{ type: string, create: boolean, form: any, set: (k: string, v: any) => void, errors: Record<string, string>, n: any, own: any }} p */
export default function ChangeForm({ type, create, form: f, set, errors, n, own }) {
  const at = (k) => ({ label: valueLabel(k), value: f[k], onChange: (v) => set(k, v), error: errors[k], testid: `net-f-${k}` })
  const members = (k, kind) => <Members {...at(k)} options={pickable(kind, n, own)} />
  return (
    <>
      {create && type !== 'vlan' && <Text {...at('iface')} maxLength={15} />}
      {create && type === 'vlan' && <Choice {...at('raw_device')} options={[['', 'Choose…'], ...rawDevices(n).map((x) => [x, x])]} />}
      {create && type === 'vlan' && <Text {...at('id')} inputMode="numeric" maxLength={4} />}
      {type === 'bridge' && members('ports', 'bridge')}
      {type === 'bridge' && <Check {...at('vlan_aware')} />}
      {type === 'bridge' && f.vlan_aware && <Text {...at('vids')} />}
      {type === 'bond' && members('slaves', 'bond')}
      {type === 'bond' && <Choice {...at('mode')} options={MODES} />}
      {type === 'bond' && WITH_HASH.includes(f.mode) && <Choice {...at('hash')} options={[['', 'Default (layer2)'], ...HASHES]} />}
      {type === 'bond' && WITH_PRIMARY.includes(f.mode) && <Choice {...at('primary')} value={f.slaves.includes(f.primary) ? f.primary : ''} options={[['', 'None'], ...f.slaves]} />}
      {type !== 'eth' && <Text {...at('cidr')} maxLength={18} />}
      {type !== 'eth' && <Text {...at('cidr6')} maxLength={49} />}
      <Text {...at('mtu')} inputMode="numeric" maxLength={5} />
      <Check {...at('autostart')} />
      <Text {...at('comment')} mono={false} maxLength={200} />
    </>
  )
}
