// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01: what stands in the cells of the two tables, on the cards of a phone and in the panel. A value that waits is always two, by `Value` of
// src/components/net/cells.jsx: the running one, and under it the staged one in amber with that word in front.
import { asItem, guestsUnsure, isSaid, vnetCount, vnetStatus, waitingStatus, zoneStatus } from '../../lib/sdn'
import { Link } from '../../lib/router'
import { Status, dash, link } from '../fw/parts'
import { Value } from '../net/cells'
import { ease, focusRing, muted } from '../ui'

const open = `rounded text-left underline-offset-2 hover:underline ${ease} ${focusRing}`
export const Unknown = () => <span className={muted}>unknown</span>

/** The name of a zone or a VNet, which opens the panel. */
export const Opener = ({ what, name, onOpen }) => (
  <button type="button" className={`font-mono font-medium ${open}`} data-testid={`sdn-open-${what}`} aria-label={`${what === 'zone' ? 'Zone' : 'VNet'} ${name}: details`} onClick={() => onOpen({ [what]: name })}>{name}</button>
)
export const GuestName = ({ g }) => <Link to={`/guests/${g.vmid}`} className={`font-medium ${link}`}>{g.name ?? `Guest ${g.vmid}`}</Link>

/** Several fields in one cell: those with something to say. */
const Fields = ({ item, fields }) => {
  const shown = fields.filter(([f]) => isSaid(item, f))
  return shown.length ? shown.map(([f, label]) => <Value key={f} i={item} field={f} label={label} />) : dash
}
/** The network of a subnet; one that is new does not run. */
export const Cidr = ({ s }) => <Value i={{ staged: s.state === 'new' ? 'new' : null, cidr: s.cidr }} field="cidr" />

const SHOWN = 3
function Guests({ v, d }) {
  if (!v.guests) return <Unknown />
  const unsure = guestsUnsure(d)
  return (
    <>
      {v.guests.slice(0, SHOWN).map((g) => <span key={g.vmid} className="block"><GuestName g={g} /></span>)}
      {v.guests.length > SHOWN && <span className={`block ${muted}`}>+{v.guests.length - SHOWN} more</span>}
      {unsure ? <span className={`block text-xs ${muted}`} data-testid="sdn-guests-unsure">not all guests read</span> : !v.guests.length && dash}
    </>
  )
}
const Waits = ({ o, kind }) => { const s = waitingStatus(o, kind); return s ? <Status status={s} wrap /> : dash }

// The columns after the name, for the table and for the cards. `empty`: there is nothing to say, so a card leaves it out.
export const ZONES = [
  { head: 'Type', cell: (z) => <Value i={asItem(z, 'zone')} field="type" /> },
  { head: 'State', cell: (z) => <Status status={zoneStatus(z)} /> },
  { head: 'Nodes', cell: (z) => <Value i={asItem(z, 'zone')} field="nodes" /> },
  { head: 'Bridge or peers', empty: (z) => !['bridge', 'peers'].some((f) => isSaid(asItem(z, 'zone'), f)), cell: (z) => <Fields item={asItem(z, 'zone')} fields={[['bridge'], ['peers']]} /> },
  { head: 'VNets', cell: (z, { d }) => <Value i={vnetCount(z, d.vnets)} field="vnets" /> },
  { head: 'Pending', empty: (z) => !z.state, cell: (z) => <Waits o={z} kind="zone" /> },
]
export const VNETS = [
  { head: 'Zone', cell: (v) => <Fields item={asItem(v, 'vnet')} fields={[['zone']]} /> },
  { head: 'Tag', empty: (v) => !isSaid(asItem(v, 'vnet'), 'tag'), cell: (v) => <Fields item={asItem(v, 'vnet')} fields={[['tag']]} /> },
  { head: 'Subnets', empty: (v) => v.subnets?.length === 0, cell: (v) => (!v.subnets ? <Unknown /> : v.subnets.length ? v.subnets.map((s, k) => <Cidr key={k} s={s} />) : dash) },
  { head: 'Guests', empty: (v, { d }) => v.guests?.length === 0 && !guestsUnsure(d), cell: (v, { d }) => <Guests v={v} d={d} /> },
  { head: 'State', cell: (v, { d }) => <Status status={vnetStatus(v, d.zones)} /> },
  { head: 'Pending', empty: (v) => !waitingStatus(v, 'vnet'), cell: (v) => <Waits o={v} kind="vnet" /> },
]
/** Under the name of a VNet stands its alias. */
export const Alias = ({ v }) => (isSaid(asItem(v, 'vnet'), 'alias') ? <span className={`block text-xs ${muted}`}><Value i={asItem(v, 'vnet')} field="alias" /></span> : null)
