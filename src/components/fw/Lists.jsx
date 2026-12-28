// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: options, NICs, aliases and IP sets as tables. Null is "could not be read", an empty list is "nothing configured".
import { UNKNOWN, optionRows, reportedErrors } from '../../lib/firewall'
import { muted } from '../ui'
import { Empty, NotRead, STICKY, Status, Table, WithMenu, dash, mono, td } from './parts'

const text = (v) => <td className={td}><span className="block max-w-[24rem] break-words">{v ?? dash}</span></td>

/** Why Overvisor changes only the comment of an IP set or alias. */
const Reserved = ({ label }) => (label ? <span className="block max-w-[16rem] text-xs" data-testid="fw-reserved">{label}</span> : null)

export function Options({ options, why, label = 'Options' }) {
  if (!options) return <NotRead what="The firewall options" why={why} />
  const { rows, rest } = optionRows(options)
  return (
    <Table label={label} heads={['Option', 'Value', 'Where from']} testid="fw-options">
      {[...rows, ...rest.map((name) => ({ key: name, label: name, text: 'Default (not known)', known: false, set: false }))].map((o) => (
        <tr key={o.key} data-option={o.key}>
          <th scope="row" className={`${td} text-left font-normal`}>{o.label}</th>
          <td className={`${td} ${o.known ? mono : ''}`}>{o.text}</td>
          <td className={`${td} ${o.set ? '' : muted}`}>{o.set ? 'Set in Proxmox' : 'Proxmox\'s default'}</td>
        </tr>
      ))}
    </Table>
  )
}

export function Nics({ nics, why }) {
  if (!nics) return <NotRead what="The NICs" why={why} />
  if (!nics.length) return <Empty>This guest has no NIC.</Empty>
  return (
    <Table label="NICs" heads={['NIC', 'Bridge', 'Firewall flag (applied)', 'Status']} testid="fw-nics">
      {nics.map((n) => (
        <tr key={n.key} data-nic={n.key}>
          <th scope="row" className={`${td} text-left font-normal ${mono}`}>{n.key}</th>
          <td className={`${td} ${mono}`}>{n.bridge ?? dash}</td>
          <td className={td}>{n.firewall ? 'On' : 'Off'}</td>
          <td className={`${td} ${STICKY}`}><div className="min-w-44">{n.firewall ? dash : <Status status={{ tone: 'warn', label: 'Never filtered', why: ['this NIC does not have the firewall flag'] }} />}</div></td>
        </tr>
      ))}
    </Table>
  )
}

/** @param {{ aliases: any[]|null, why: string, empty: string, labelOf?: (alias: any) => string|null, menuOf?: (alias: any) => any, usedOf?: (alias: any) => any, chipOf?: (alias: any) => any,
 * stateOf?: (alias: any) => any }} p  usedOf: who uses it, a column of its own; chipOf: why it cannot be changed; stateOf: what is wrong with it */
export function Aliases({ aliases, why, empty, labelOf, menuOf, usedOf, chipOf, stateOf }) {
  if (!aliases) return <NotRead what="The aliases" why={why} />
  if (!aliases.length) return <Empty>{empty}</Empty>
  return (
    <Table label="Aliases" heads={['Alias', ...(usedOf ? ['Used by'] : []), 'Address', 'IP version', 'Comment']} testid="fw-aliases">
      {aliases.map((a) => (
        <tr key={a.name}>
          <th scope="row" className={`${td} text-left font-normal`}><WithMenu menu={menuOf?.(a)}><span className={mono}>{a.name}</span><Reserved label={labelOf?.(a)} />{stateOf?.(a)}{chipOf?.(a)}</WithMenu></th>
          {usedOf && <td className={td} data-cell="used">{usedOf(a)}</td>}
          <td className={`${td} ${mono}`}>{a.cidr ?? dash}</td>
          <td className={td}>{a.ipversion ? `IPv${a.ipversion}` : dash}</td>
          {text(a.comment)}
        </tr>
      ))}
    </Table>
  )
}

function Entry({ e, menu, statusOf = (own) => own }) {
  const odd = e.nomatch == null ? ['Proxmox\'s value for nomatch makes no sense, so it is not known whether this entry is in the set or excluded'] : []
  const status = statusOf(e.errors ? { tone: 'bad', label: 'Skipped', why: [reportedErrors(e.errors), ...odd] } : odd.length ? { tone: 'unknown', label: UNKNOWN, why: odd } : null)
  return (
    <>
      <td className={`${td} ${mono}`}><WithMenu menu={menu}>{e.cidr ?? dash}</WithMenu></td>
      <td className={td}>{e.nomatch == null ? UNKNOWN : e.nomatch ? 'Excluded (nomatch)' : 'In the set'}</td>
      {text(e.comment)}
      <td className={`${td} ${STICKY}`} data-cell="status">{status ? <Status status={status} /> : <span className={muted}>No error reported</span>}</td>
    </>
  )
}

/** One row per entry; the set's name spans its rows. @param {{ sets: any[]|null, why: string, whyOf: (name: string) => string, empty: string,
 *   labelOf?: (set: any) => string|null, menuOf?: (set: any) => any, entryMenuOf?: (set: any, entry: any) => any, usedOf?: (set: any) => any, chipOf?: (set: any) => any,
 *   stateOf?: (set: any) => any, entryStatusOf?: (set: any, entry: any, own: any) => any }} p  stateOf: what is to be known about the set itself; entryStatusOf: the status of an entry instead of `own` */
export function IpSets({ sets, why, whyOf, empty, labelOf, menuOf, entryMenuOf, usedOf, chipOf, stateOf, entryStatusOf }) {
  if (!sets) return <NotRead what="The IP sets" why={why} />
  if (!sets.length) return <Empty>{empty}</Empty>
  return (
    <Table label="IP sets" heads={['IP set', ...(usedOf ? ['Used by'] : []), 'Entry', 'Match', 'Comment', 'Status']} testid="fw-ipsets">
      {sets.map((s) => {
        const rows = s.entries?.length ? s.entries : [null]
        return rows.map((e, i) => (
          <tr key={`${s.name}/${i}`} data-testid="fw-ipset-entry" data-set={s.name}>
            {i === 0 && (
              <th scope="rowgroup" rowSpan={rows.length} className={`${td} text-left font-normal`}>
                <WithMenu menu={menuOf?.(s)}><span className={mono}>{s.name}</span>{s.comment && <span className={`block text-xs ${muted}`}>{s.comment}</span>}<Reserved label={labelOf?.(s)} />{stateOf?.(s)}{chipOf?.(s)}</WithMenu>
              </th>
            )}
            {i === 0 && usedOf && <td rowSpan={rows.length} className={td} data-cell="used">{usedOf(s)}</td>}
            {e ? <Entry e={e} menu={entryMenuOf?.(s, e)} statusOf={entryStatusOf && ((own) => entryStatusOf(s, e, own))} /> : (
              <td colSpan={4} className={`${td} ${muted}`}>{s.entries ? 'No entries' : `The entries could not be read: ${whyOf(s.name).replace(/^could not be read: /, '')}`}</td>
            )}
          </tr>
        ))
      })}
    </Table>
  )
}
