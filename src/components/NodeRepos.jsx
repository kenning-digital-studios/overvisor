// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05: the node's configured APT repositories as a table (so a deb and a
// deb-src line for the same URI differ), one row per entry of Proxmox's files[] (not
// standard-repos), each Proxmox warning on the entry it belongs to. Amber and rose are Proxmox's own judgement (a
// warning or a file error it emitted). Compact; no tooltips; no explanatory text.
import { moreText, repoRows } from '../lib/nodeRepos'
import { focusRing, muted } from './ui'

const COLUMNS = ['Origin', 'Types', 'URI', 'Suites', 'Components', 'Enabled', 'File', 'Warning']
const dash = <span className={muted}>—</span>
/** Values separated by spaces, each kept whole: lines break only between values (never at "trixie-|updates"). */
const words = (v) => (v.length ? v.map((x, i) => <span key={i}>{i > 0 && ' '}<span className="whitespace-nowrap">{x}</span></span>) : dash)

/** The basename on screen; the full path is the cell's accessible name (sr-only: the cell is `relative` so the
 * absolutely positioned text stays inside the scroll region). */
const File = ({ row }) => (row.path ? (
  <><span aria-hidden="true">{row.file}</span><span className="sr-only">{row.path}</span>{row.kind === 'unmatched' && row.index !== null && <> <span className={`font-sans ${muted}`}>index {row.index}</span></>}</>
) : row.kind === 'unmatched' && row.index !== null ? <span className={muted}>index {row.index}</span> : dash)
/** What the API's cut left out of one cell's list (review F2). */
const More = ({ n }) => (n ? <div className={`font-sans ${muted}`} data-testid="repo-more-cell">{moreText(n)}</div> : null)
// Review L1: every cell the same top padding, so the Origin text lines up with the rest of the row.
const td = 'py-1.5 pr-3'

export default function NodeRepos({ repositories }) {
  const rows = repoRows(repositories)
  if (!rows.length) return <p className={`text-sm ${muted}`}>No repositories configured.</p>
  return (
    <div className={`overflow-x-auto ${focusRing}`} data-scroll-region="x" role="region" aria-label="Repositories table" tabIndex={0}>
      <table className="w-full text-left text-sm" data-testid="node-repos">
        <thead className={`text-xs uppercase ${muted}`}>
          <tr>{COLUMNS.map((c) => <th key={c} scope="col" className="whitespace-nowrap py-1 pr-3 font-medium last:pr-0">{c}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {rows.map((r) => (r.kind === 'more' ? (
            <tr key={r.key} data-testid="repo-more"><td colSpan={COLUMNS.length} className={`py-1.5 ${muted}`}>{r.text}</td></tr>
          ) : r.kind === 'error' ? (
            <tr key={r.key} data-testid="repo-error" className="align-top">
              <td className={td} data-cell="origin">{dash}</td><td className={td}>{dash}</td><td className={td}>{dash}</td><td className={td}>{dash}</td>
              <td className={td}>{dash}</td><td className={td}>{dash}</td>
              <td className={`relative whitespace-nowrap font-mono ${td}`} data-cell="file"><File row={r} /></td>
              <td className="py-1.5 font-medium text-rose-700 dark:text-rose-300" data-cell="warning">{r.error ?? dash}</td>
            </tr>
          ) : (
            <tr key={r.key} data-testid={r.kind === 'entry' ? 'repo-row' : 'repo-unmatched'} data-enabled={r.enabled === null ? undefined : r.enabled ? '1' : '0'}
              className={`align-top ${r.enabled === false ? 'text-slate-500 dark:text-slate-400' : ''}`}>
              <td className={`whitespace-nowrap ${td}`} data-cell="origin">{r.origin ?? dash}</td>
              <td className={td} data-cell="types">{r.types.length ? words(r.types) : !r.more.types && dash}<More n={r.more.types} /></td>
              <td className={`whitespace-nowrap font-mono ${td}`} data-cell="uri">{r.uris.length ? r.uris.map((u, i) => <div key={i}>{u}</div>) : !r.more.uris && dash}<More n={r.more.uris} /></td>
              <td className={td} data-cell="suites">{r.suites.length ? words(r.suites) : !r.more.suites && dash}<More n={r.more.suites} /></td>
              <td className={td} data-cell="components">{r.components.length ? words(r.components) : !r.more.components && dash}<More n={r.more.components} /></td>
              <td className={`whitespace-nowrap ${td}`} data-cell="enabled">{r.enabled === null ? dash : r.enabled ? 'On' : 'Off'}</td>
              <td className={`relative whitespace-nowrap font-mono ${td}`} data-cell="file"><File row={r} /></td>
              <td className="min-w-[14rem] py-1.5" data-cell="warning">
                {r.warnings.map((w, i) => <div key={i} className="text-amber-800 dark:text-amber-300">{w}</div>)}<More n={r.more.warnings} />
              </td>
            </tr>
          )))}
        </tbody>
      </table>
    </div>
  )
}
