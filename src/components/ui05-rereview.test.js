// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review: passing pin for a mutant that survived the golden file.
// J1: the e2e port joining an origin by path only. No golden case has two entries in one file with different origins.
import { expect, it } from 'vitest'
import { aptRepositories } from '../../e2e/aptRepositories.mjs'

it('J1: the port joins an origin by path and index', () => {
  const out = aptRepositories({ files: [{ path: '/a.sources', repositories: [{}, {}] }],
    infos: [{ kind: 'origin', message: 'First', path: '/a.sources', index: '0' }, { kind: 'origin', message: 'Second', path: '/a.sources', index: 1 }] })
  expect(out.entries.map((e) => e.origin)).toEqual(['First', 'Second'])
})
