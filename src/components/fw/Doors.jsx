// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4: "Access to nodes", one row per node and one column per check, on the page and in the dialog that turns the cluster's firewall on; and the steps for
// the nodes' consoles when nothing answers any more. The words are src/lib/fwdoors.js's.
import { CopyButton } from '../VmIps'
import { doorColumns, doorRows } from '../../lib/fwdoors'
import { muted } from '../ui'
import { Chip, Empty, NodeLink, Status, Table, mono, td } from './parts'

/** @param {{ rows: import('../../lib/fwdoors').Door[], label?: string, testid?: string, old?: boolean, by?: boolean }} p old: it is not known whether they still hold; by: say what lets each check pass */
export function DoorsTable({ rows, label = 'Access to nodes', testid = 'fw-doors', old = false, by = false }) {
  if (!rows.length) return <Empty testid="fw-doors-none">This cluster has no nodes.</Empty>
  return (
    <Table label={label} testid={testid} heads={['Node', ...doorColumns(rows).map((d) => d.head)]}>
      {doorRows(rows, { old }).map((r) => (
        <tr key={r.node} data-testid="fw-door-row" data-node={r.node}>
          <th scope="row" className={`${td} text-left font-normal`}>
            <NodeLink node={r.node} />
            {/* on a phone most columns are out of sight: what is not open is here too */}
            {r.worst && <span aria-hidden="true" className="mt-0.5 block md:hidden"><Chip status={r.worst} /></span>}
          </th>
          {r.cells.map((c) => (
            <td key={c.check} className={td} data-check={c.check}>
              {c.list.map((x, i) => (
                <div key={x.link ?? i} className={`${x.status.why.length ? 'min-w-[14rem]' : by && x.by ? 'min-w-[9rem]' : 'whitespace-nowrap'} ${i ? 'mt-1' : ''}`}>
                  {x.link != null && <span className={`mr-1.5 text-xs ${muted}`}>Link <span className={mono}>{x.link}</span></span>}<Status status={x.status} />
                  {by && x.by && <span data-testid="fw-door-by" className="mt-0.5 block text-xs">{x.by}</span>}
                </div>
              ))}
            </td>
          ))}
        </tr>
      ))}
    </Table>
  )
}

/** What to do on the nodes' consoles, each command with a button that copies it. @param {{ steps: import('../../lib/fwdoors').Step[] }} p */
export const Steps = ({ steps }) => (
  <ol className="list-decimal space-y-1.5 pl-5 text-sm" data-testid="fw-steps">
    {steps.map((s, i) => (
      <li key={i}>
        {s.text}
        {s.command && (
          <span className="mt-0.5 flex items-start gap-1">
            <code className={`min-w-0 rounded bg-slate-900/[0.06] px-1.5 py-0.5 text-xs [overflow-wrap:anywhere] dark:bg-white/10 ${mono}`}>{s.command}</code>
            <CopyButton text={s.command} testid="fw-step-copy" />
          </span>
        )}
      </li>
    ))}
  </ol>
)
