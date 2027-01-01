// SPDX-License-Identifier: AGPL-3.0-or-later
// Which groups see or change each cluster, with the names as clusters.json has them. Read only: the groups are managed at the sign-in
// provider and the files on the host, where site.json can give a group a name to show. The API gives `access` only to a person who is admin everywhere; without it there is no table.
import { useId } from 'react'
import { card, hairline, muted } from '../ui'

const Groups = ({ ids, names }) => (ids?.length
  ? <ul className="space-y-0.5">{ids.map((g) => (Object.hasOwn(names, g)
    ? <li key={g} title={g} className="[overflow-wrap:anywhere]">{names[g]}</li>
    : <li key={g} className="font-mono text-[13px] [overflow-wrap:anywhere]">{g}</li>))}</ul>
  : <span className={muted}>—</span>)

/** @param {{ rows: Array<{ id: string, name: string, access?: null | { view: string[], admin: string[] } }>, names?: Record<string, string> }} props `names`: of groups, by what the file has */
export default function AccessTable({ rows, names = {} }) {
  const id = useId()
  const shown = rows.filter((c) => c.access !== undefined)
  if (!shown.length) return null
  return (
    <section aria-labelledby={id} className="space-y-2" data-testid="access">
      <h2 id={id} className="text-lg font-semibold">Access</h2>
      <div className={`overflow-hidden ${card}`}>
        <table className="w-full table-fixed text-left text-sm">
          <thead className={`border-b text-xs uppercase tracking-wide ${hairline} ${muted}`}>
            <tr>{['Cluster', 'View', 'Admin'].map((h) => <th key={h} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr>
          </thead>
          <tbody>
            {shown.map((c) => (
              <tr key={c.id} data-cluster={c.id} className={`border-b align-top last:border-0 ${hairline}`}>
                <th scope="row" className="px-3 py-2 font-medium [overflow-wrap:anywhere]">{c.name}</th>
                <td className="px-3 py-2">{c.access ? <Groups ids={c.access.view} names={names} /> : 'All who sign in'}</td>
                <td className="px-3 py-2"><Groups ids={c.access?.admin} names={names} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}
