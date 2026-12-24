// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-05 review fixes: F2 (what a cut leaves out is counted on screen), L1 (every
// cell the same padding), L2 (an unmatched warning shows Proxmox's index), L3 (a warning is never an empty cell), L4
// (the e2e mock's port gives the API's output on every golden case).
import { cleanup, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import { aptRepositories } from '../../e2e/aptRepositories.mjs'
import GOLDEN from '../../fixtures/ui05-apt-golden.json'
import NodeRepos from './NodeRepos'
import { repoRows, warningText } from '../lib/nodeRepos'

afterEach(cleanup)
const byName = Object.fromEntries(GOLDEN.cases.map((c) => [c.name, c]))

describe('L4: e2e/aptRepositories.mjs = api/app/nodes.py apt_repositories', () => {
  for (const c of GOLDEN.cases) it(c.name, () => expect(aptRepositories(c.input)).toEqual(c.output))
})

describe('F2: cuts are counted on screen', () => {
  it('every bound: rows and cells say how many are not shown', () => {
    render(h(NodeRepos, { repositories: byName['F2: every bound'].output }))
    expect(screen.getAllByTestId('repo-row')).toHaveLength(200)
    expect(screen.getAllByTestId('repo-more').map((r) => r.textContent)).toEqual([
      '3 more repositories not shown', '5 more warnings not shown', '3 more errors not shown'])
    expect(screen.getAllByTestId('repo-unmatched')).toHaveLength(200)
    expect(screen.getAllByTestId('repo-error')).toHaveLength(200)
    const first = screen.getAllByTestId('repo-row')[0]
    const more = (c) => first.querySelector(`[data-cell="${c}"] [data-testid="repo-more-cell"]`)?.textContent
    expect([more('types'), more('uri'), more('suites'), more('components'), more('warning')]).toEqual(['4 more not shown', '2 more not shown', '1 more not shown', '3 more not shown', '5 more not shown'])
    expect(first.querySelectorAll('[data-cell="warning"] .text-amber-800')).toHaveLength(20)
    // the "more" row spans the table: one cell, no explanation beyond the count
    for (const r of screen.getAllByTestId('repo-more')) expect(r.querySelectorAll('td')).toHaveLength(1)
  })
  it('the example data: nothing cut, no "more" anywhere', () => {
    render(h(NodeRepos, { repositories: byName['node1 example'].output }))
    expect(screen.queryAllByTestId('repo-more')).toHaveLength(0)
    expect(screen.queryAllByTestId('repo-more-cell')).toHaveLength(0)
  })
  it('an answer without totals (older API) shows no count', () => {
    const rows = repoRows({ entries: [{ path: '/a', index: 0, uris: ['u'] }], errors: [], unmatched: [] })
    expect(rows.map((r) => r.kind)).toEqual(['entry'])
    expect(rows[0].more).toEqual({ types: 0, uris: 0, suites: 0, components: 0, warnings: 0 })
  })
})

describe('L1/L2/L3', () => {
  it('L1: every cell of an entry row has the same top padding', () => {
    render(h(NodeRepos, { repositories: byName['node1 example'].output }))
    const tds = screen.getAllByTestId('repo-row')[0].querySelectorAll('td')
    expect(tds).toHaveLength(8)
    for (const td of tds) expect(td.className).toContain('py-1.5')
  })
  it("L2: an unmatched warning's row shows Proxmox's index next to the file", () => {
    render(h(NodeRepos, { repositories: byName['node1 example, a file error and an unmatched warning'].output }))
    const f = screen.getByTestId('repo-unmatched').querySelector('[data-cell="file"]')
    expect(f.textContent).toBe('gone.list/etc/apt/sources.list.d/gone.list index 3')
    expect(f.querySelector('[aria-hidden="true"]').textContent).toBe('gone.list')
  })
  it('L2: no path, an index: the index alone; neither: a dash', () => {
    render(h(NodeRepos, { repositories: { entries: [], errors: [], unmatched: [{ path: null, index: 0, kind: 'warning', message: 'm', property: null }, { path: null, index: null, kind: 'warning', message: 'n', property: null }] } }))
    expect(screen.getAllByTestId('repo-unmatched').map((r) => r.querySelector('[data-cell="file"]').textContent)).toEqual(['index 0', '—'])
  })
  it('L3: no message and no property: Proxmox\'s kind, never an empty cell', () => {
    expect(warningText({ kind: 'ignore-pre-upgrade-warning', message: null, property: null })).toBe('ignore-pre-upgrade-warning')
    expect(warningText({ kind: 'warning', message: null, property: 'Suites' })).toBe('Suites: warning')
    const out = byName['F1: every field of the wrong type'].output
    render(h(NodeRepos, { repositories: out }))
    for (const r of [...screen.getAllByTestId('repo-row'), ...screen.getAllByTestId('repo-unmatched')]) {
      const w = r.querySelector('[data-cell="warning"]')
      if (r.dataset.testid === 'repo-unmatched' || w.children.length) expect(w.textContent).not.toBe('')
    }
    expect(screen.getAllByTestId('repo-row')[1].querySelector('[data-cell="warning"]').textContent).toBe('ignore-pre-upgrade-warning')
  })
})

describe('Types column (15:01)', () => {
  const cell = (r, c) => r.querySelector(`[data-cell="${c}"]`).textContent
  it('deb and deb-src for the same URI in one file: two rows that differ in Types', () => {
    render(h(NodeRepos, { repositories: byName['Types: deb and deb-src for the same URI in one file'].output }))
    const rows = screen.getAllByTestId('repo-row')
    expect(rows.map((r) => [cell(r, 'types'), cell(r, 'uri'), cell(r, 'suites')])).toEqual([
      ['deb', 'http://deb.debian.org/debian/', 'trixie'], ['deb-src', 'http://deb.debian.org/debian/', 'trixie']])
  })
  it('several types on one entry, as Proxmox gives them', () => {
    render(h(NodeRepos, { repositories: byName['Types: several types on one entry'].output }))
    expect(cell(screen.getByTestId('repo-row'), 'types')).toBe('deb deb-src')
  })
  it('missing or malformed Types: a dash, nothing invented', () => {
    render(h(NodeRepos, { repositories: byName['Types: missing'].output }))
    expect(cell(screen.getByTestId('repo-row'), 'types')).toBe('—')
    cleanup()
    render(h(NodeRepos, { repositories: byName['Types: not a list'].output }))
    expect(screen.getAllByTestId('repo-row').map((r) => cell(r, 'types'))).toEqual(['—', '—', '—', 'deb-src', '—'])
  })
  it('the example data: every entry deb; header between Origin and URI', () => {
    render(h(NodeRepos, { repositories: byName['node1 example'].output }))
    expect([...document.querySelectorAll('thead th')].map((x) => x.textContent).slice(0, 3)).toEqual(['Origin', 'Types', 'URI'])
    expect(screen.getAllByTestId('repo-row').map((r) => cell(r, 'types'))).toEqual(Array(7).fill('deb'))
  })
})
