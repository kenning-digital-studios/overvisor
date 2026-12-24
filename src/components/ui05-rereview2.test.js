// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-05 re-review 2: passing pins for Types-path mutants that survived.
import { cleanup, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, expect, it } from 'vitest'
import NodeRepos from './NodeRepos'

afterEach(cleanup)
const e = (o) => ({ path: '/etc/apt/sources.list', index: 0, file_type: 'list', enabled: 1, types: ['deb'], types_total: 1, uris: ['u'], suites: ['s'], components: ['c'], signed_by: null, origin: 'O', warnings: [], ...o })
const types = (o) => {
  render(h(NodeRepos, { repositories: { entries: [e(o)], errors: [], unmatched: [] } }))
  return screen.getByTestId('repo-row').querySelector('[data-cell="types"]')
}

it('T10: each type is kept whole: "deb-src" never breaks at its hyphen; lines break only between types', () => {
  const cell = types({ types: ['deb', 'deb-src'], types_total: 2 })
  expect(cell.textContent).toBe('deb deb-src')
  expect([...cell.querySelectorAll('.whitespace-nowrap')].map((x) => x.textContent)).toEqual(['deb', 'deb-src'])
  expect(cell.className).not.toContain('whitespace-nowrap')
})

it('T8: only Proxmox strings are shown as types', () => {
  expect(types({ types: [5, null, 'deb', { a: 1 }], types_total: 1 }).textContent).toBe('deb')
})
