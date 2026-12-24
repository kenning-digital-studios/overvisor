// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-05 review: passing pins for mutants that survived ui05.test.js.
import { cleanup, render, screen, within } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, expect, it } from 'vitest'
import NodeRepos from './NodeRepos'

afterEach(cleanup)
const e = (o) => ({ path: '/etc/apt/sources.list.d/a.sources', index: 0, file_type: 'sources', enabled: 1, types: ['deb'], uris: ['u'], suites: ['s'], components: ['c'], signed_by: null, origin: 'O', warnings: [], ...o })

it('J10/J11: every URI and every warning of an entry is shown, one line each', () => {
  render(h(NodeRepos, { repositories: { entries: [e({ uris: ['http://a/', 'http://b/'], warnings: [{ kind: 'warning', message: 'm1', property: 'Suites' }, { kind: 'ignore-pre-upgrade-warning', message: 'm2', property: null }] })], errors: [], unmatched: [] } }))
  const row = screen.getByTestId('repo-row')
  expect(within(row).getByText('http://a/')).toBeTruthy()
  expect(within(row).getByText('http://b/')).toBeTruthy()
  expect(row.querySelector('[data-cell="warning"]').children.length).toBe(2)
  expect(row.querySelector('[data-cell="warning"]').textContent).toBe('Suites: m1m2')
})

it('J3: a boolean Enabled (the apidoc type) shows On/Off', () => {
  render(h(NodeRepos, { repositories: { entries: [e({ enabled: true }), e({ index: 1, enabled: false })], errors: [], unmatched: [] } }))
  expect(screen.getAllByTestId('repo-row').map((r) => r.querySelector('[data-cell="enabled"]').textContent)).toEqual(['On', 'Off'])
})
