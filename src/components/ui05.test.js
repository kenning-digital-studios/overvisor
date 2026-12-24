// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-05: the node page's repositories table. One row per configured entry (api/app/nodes.py apt_repositories), each
// Proxmox warning on its own entry with its property, disabled entries Off and muted, file errors and unmatched
// warnings as rows of their own; no standard-repos list, no tooltips.
import { cleanup, render, screen, within } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, describe, expect, it } from 'vitest'
import NodeRepos from './NodeRepos'
import { basename, repoRows, warningText } from '../lib/nodeRepos'

afterEach(cleanup)
const D = '/etc/apt/sources.list.d/'
const entry = (file, o = {}) => ({ path: D + file, index: 0, file_type: 'list', enabled: 1, types: ['deb'], uris: [], suites: ['trixie'], components: ['main'], signed_by: null, origin: 'Proxmox', warnings: [], ...o })
// node1 (fixtures/acme-lab/apt-repositories-node1.json through apt_repositories), the four rows that matter
const NODE4 = {
  entries: [
    entry('debian.sources', { file_type: 'sources', origin: 'Debian', uris: ['http://deb.debian.org/debian/'], suites: ['trixie', 'trixie-updates'], components: ['main', 'contrib', 'non-free-firmware'] }),
    entry('example.list', { origin: 'Example stable', uris: ['https://packages.example.com/apt/'], suites: ['stable'],
      warnings: [{ kind: 'warning', message: "use the name of the stable distribution instead of 'stable'!", property: 'Suites' }] }),
    entry('pve-enterprise.sources', { enabled: 0, uris: ['https://enterprise.proxmox.com/debian/pve'], components: ['pve-enterprise'] }),
    entry('ceph-no-sub.list', { uris: ['http://download.proxmox.com/debian/ceph-tentacle'], components: ['no-subscription'] }),
  ],
  errors: [],
  unmatched: [],
}

describe('repoRows', () => {
  it('entries in order, then unmatched warnings, then file errors', () => {
    const rows = repoRows({ ...NODE4, unmatched: [{ path: D + 'gone.list', index: 3, kind: 'warning', message: 'm', property: 'URIs' }], errors: [{ path: D + 'broken.list', error: 'bad' }] })
    expect(rows.map((r) => [r.kind, r.file])).toEqual([['entry', 'debian.sources'], ['entry', 'example.list'], ['entry', 'pve-enterprise.sources'], ['entry', 'ceph-no-sub.list'], ['unmatched', 'gone.list'], ['error', 'broken.list']])
    expect(rows[4].warnings).toEqual(['URIs: m'])
    expect(rows[2].enabled).toBe(false)
  })
  it('warning text is Proxmox message with its property', () => {
    expect(warningText({ property: 'Suites', message: 'x!' })).toBe('Suites: x!')
    expect(warningText({ message: 'x!' })).toBe('x!')
    expect(warningText({})).toBe('warning') // review L3: never empty
  })
  it('basename', () => {
    expect(basename('/etc/apt/sources.list.d/example.list')).toBe('example.list')
    expect(basename(null)).toBeNull()
  })
  it('malformed input gives no rows, never throws', () => {
    for (const bad of [null, undefined, 3, 'x', [], { entries: 'x', errors: {}, unmatched: 5 }, { entries: [null, 1] }]) expect(repoRows(bad)).toEqual([])
    expect(repoRows({ entries: [{ uris: 'x', suites: [1, 's'] }] })[0]).toMatchObject({ uris: [], suites: ['s'], enabled: null, file: null })
  })
})

describe('NodeRepos', () => {
  it('node1: the seven columns; the mail1 warning on the mail1 row; Off rows muted; no standard-repos', () => {
    render(h(NodeRepos, { repositories: NODE4 }))
    const t = screen.getByTestId('node-repos')
    expect([...t.querySelectorAll('thead th')].map((x) => x.textContent)).toEqual(['Origin', 'Types', 'URI', 'Suites', 'Components', 'Enabled', 'File', 'Warning'])
    const rows = screen.getAllByTestId('repo-row')
    expect(rows).toHaveLength(4)
    const cell = (r, c) => r.querySelector(`[data-cell="${c}"]`)
    const third = rows[1]
    expect(cell(third, 'origin').textContent).toBe('Example stable')
    expect(cell(third, 'uri').textContent).toBe('https://packages.example.com/apt/')
    expect(cell(third, 'suites').textContent).toBe('stable')
    expect(cell(third, 'enabled').textContent).toBe('On')
    expect(cell(third, 'warning').textContent).toBe("Suites: use the name of the stable distribution instead of 'stable'!")
    expect(cell(third, 'warning').firstChild.className).toContain('text-amber-800')
    // only the mail1 row has a warning
    expect(rows.filter((r) => cell(r, 'warning').textContent)).toEqual([third])
    // the file: basename on screen, the full path as accessible text
    const f = cell(third, 'file')
    expect(f.querySelector('[aria-hidden="true"]').textContent).toBe('example.list')
    expect(f.querySelector('.sr-only').textContent).toBe('/etc/apt/sources.list.d/example.list')
    expect(cell(rows[0], 'suites').textContent).toBe('trixie trixie-updates')
    expect(cell(rows[0], 'components').textContent).toBe('main contrib non-free-firmware')
    // disabled: stays, Off, muted
    expect(cell(rows[2], 'enabled').textContent).toBe('Off')
    expect(rows[2].getAttribute('data-enabled')).toBe('0')
    expect(rows[2].className).toContain('text-slate-500')
    expect(rows[3].className).not.toContain('text-slate-500')
    expect(t.textContent).not.toMatch(/not configured|Umbrella|Ceph Squid/)
    expect(document.querySelectorAll('[title], [role=tooltip]')).toHaveLength(0)
  })

  it('a file error and an unmatched warning are rows of their own', () => {
    render(h(NodeRepos, { repositories: { ...NODE4, errors: [{ path: D + 'broken.list', error: 'malformed entry on line 1' }], unmatched: [{ path: D + 'gone.list', index: 3, kind: 'warning', message: 'gone', property: 'URIs' }] } }))
    const e = screen.getByTestId('repo-error')
    expect(within(e).getByText('broken.list')).toBeTruthy()
    expect(e.querySelector('[data-cell="warning"]').textContent).toBe('malformed entry on line 1')
    expect(e.querySelector('[data-cell="warning"]').className).toContain('text-rose-700')
    const u = screen.getByTestId('repo-unmatched')
    expect(u.querySelector('[data-cell="file"] .sr-only').textContent).toBe(D + 'gone.list')
    expect(u.querySelector('[data-cell="warning"]').textContent).toBe('URIs: gone')
    expect(u.querySelector('[data-cell="enabled"]').textContent).toBe('—')
  })

  it('nothing configured: one line', () => {
    render(h(NodeRepos, { repositories: { entries: [], errors: [], unmatched: [] } }))
    expect(screen.queryByTestId('node-repos')).toBeNull()
    expect(screen.getByText('No repositories configured.')).toBeTruthy()
  })
})
