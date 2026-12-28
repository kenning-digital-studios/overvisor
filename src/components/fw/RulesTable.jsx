// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01: one list of firewall rules. Every rule says whether it filters, and if not, why. The rules
// of a guest and of a security group get a menu (`menuOf`).
import { NOT_ACTIVE, TYPES, filterRows, ruleOn } from '../../lib/firewall'
import { Chip, Empty, NotRead, STICKY, WithMenu, Status, Table, dash, mono, td } from './parts'

const HEADS = ['#', 'On', 'Type', 'Action', 'Macro', 'Protocol', 'Source', 'Source port', 'Destination', 'Dest. port', 'Interface', 'Log', 'Comment', 'Status']
const value = (v) => <td className={`${td} whitespace-nowrap ${mono}`}>{v ?? dash}</td>
/** An address list can be long: it breaks inside its own column. */
const address = (v) => <td className={`${td} ${mono}`}><span className="block min-w-[7rem] max-w-[16rem] break-words">{v ?? dash}</span></td>

/**
 * @param {{ rules: any[]|null, statusOf: (rule: any) => import('../../lib/firewall').Status, label: string, inactiveOnly?: boolean,
 *   empty: string, why?: string, testid?: string, menuOf?: (rule: any, index: number) => any }} p  why: the reason when `rules` is null
 */
export default function RulesTable({ rules, statusOf, label, inactiveOnly = false, empty, why, testid = 'fw-rules', menuOf }) {
  if (!rules) return <NotRead what={label} why={why} />
  if (!rules.length) return <Empty>{empty}</Empty>
  const { shown, hiddenUnknown } = filterRows(rules.map((rule, i) => ({ rule, i, status: statusOf(rule) })), inactiveOnly)
  const hidden = hiddenUnknown > 0 && <Empty testid="fw-hidden-unknown">{hiddenUnknown === 1 ? '1 rule whose status is unknown is hidden.' : `${hiddenUnknown} rules whose status is unknown are hidden.`}</Empty>
  if (!shown.length) return <>{<Empty testid="fw-none-inactive">No rule here is marked &ldquo;{NOT_ACTIVE}&rdquo;.</Empty>}{hidden}</>
  return (
    <>
      <Table label={label} heads={HEADS} testid={testid}>
        {shown.map(({ rule: r, i, status }) => {
          const on = ruleOn(r)
          return (
            <tr key={i} data-testid="fw-rule" data-pos={r.pos} data-active={status.tone === 'unknown' ? 'unknown' : String(r.active)}>
              <th scope="row" className={`${td} text-left font-normal ${mono}`}>
                <WithMenu menu={menuOf?.(r, i)}>
                  {r.pos}
                  {/* on a phone the Status column is far to the right: its chip is here too */}
                  {status.label !== 'Active' && <span aria-hidden="true" className="mt-0.5 block font-sans md:hidden"><Chip status={status} /></span>}
                </WithMenu>
              </th>
              <td className={td}>{on === null ? 'Unknown' : on ? 'Yes' : 'No'}</td>
              <td className={td}>{r.type ? TYPES[r.type] ?? r.type : 'Unknown'}</td>
              {value(r.action)}
              {value(r.macro)}
              <td className={`${td} whitespace-nowrap ${mono}`}>{r.proto ?? (r.icmp_type ? null : dash)}{r.icmp_type && <span className="block">type {r.icmp_type}</span>}</td>
              {address(r.source)}
              {value(r.sport)}
              {address(r.dest)}
              {value(r.dport)}
              {value(r.iface)}
              {value(r.log)}
              <td className={td}><span className="block min-w-[8rem] max-w-[20rem] break-words">{r.comment ?? dash}</span></td>
              <td className={`${td} ${STICKY}`} data-cell="status"><div className="w-56"><Status status={status} /></div></td>
            </tr>
          )
        })}
      </Table>
      {hidden}
    </>
  )
}
