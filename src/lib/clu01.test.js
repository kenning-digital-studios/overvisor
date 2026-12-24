// SPDX-License-Identifier: AGPL-3.0-or-later
// CLU-01: cluster-scoped paths, the per-cluster API base, the registry helpers and the search across clusters.
import { afterEach, describe, expect, it } from 'vitest'
import { buildIndex } from '../components/CommandPalette'
import { createOpsClient } from '../data/ops'
import { createPveAdapter } from '../data/pve'
import { _resetCluster, apiBase, cp, currentCluster, legacyRedirect, onClusterChange, setCurrentCluster, setDefaultCluster, splitClusterPath } from './cluster'
import { byAttention, clusterHealth, clusterProblem } from './clusters'
import { scoped } from './router'

afterEach(() => _resetCluster('acme-lab'))

describe('cluster paths', () => {
  it('prefixes the cluster pages with /c/<cid>, keeps query and hash, leaves the rest alone', () => {
    setCurrentCluster('lab2')
    expect(cp('/guests')).toBe('/c/lab2/guests')
    expect(cp('/guests/201?panel=cpu#x')).toBe('/c/lab2/guests/201?panel=cpu#x')
    for (const p of ['/storage?q=nfs1', '/nodes/lab-a', '/ha', '/activity?task=UPID:x', '/new/vm', '/deploy?template=901', '/jobs/abc', '/console/node2/218']) {
      expect(cp(p)).toBe(`/c/lab2${p}`)
    }
    for (const p of ['/', '/clusters', '/c/acme-lab/guests', '/guestsx', '/oauth2/sign_out', 'guests']) expect(cp(p)).toBe(p)
    expect(cp('/guests/1', 'edge')).toBe('/c/edge/guests/1')
  })
  it('the router wrappers scope strings and {pathname} objects; a search-only target is left alone', () => {
    setCurrentCluster('acme-lab')
    expect(scoped('/nodes/node2')).toBe('/c/acme-lab/nodes/node2')
    expect(scoped({ pathname: '/guests', search: '?f=x' })).toEqual({ pathname: '/c/acme-lab/guests', search: '?f=x' })
    expect(scoped({ search: '?panel=cpu' })).toEqual({ search: '?panel=cpu' })
    expect(scoped(-1)).toBe(-1)
  })
  it('old URLs go to the default cluster', () => {
    expect(legacyRedirect('/guests/218')).toBe('/c/acme-lab/guests/218')
    setDefaultCluster('lab2')
    expect(legacyRedirect('/nodes/node4')).toBe('/c/lab2/nodes/node4')
    expect(legacyRedirect('/clusters')).toBe(null)
    expect(legacyRedirect('/')).toBe(null)
  })
  it('splits /c/<cid>/… and refuses ids that are not slugs', () => {
    expect(splitClusterPath('/c/lab2/guests/201')).toEqual({ cid: 'lab2', rest: '/guests/201' })
    expect(splitClusterPath('/c/lab2')).toEqual({ cid: 'lab2', rest: '' })
    expect(splitClusterPath('/c/Lab2/guests')).toBe(null)
    expect(splitClusterPath('/guests')).toBe(null)
    expect(() => setCurrentCluster('../x')).toThrow(TypeError)
    expect(() => apiBase('a/b')).toThrow(TypeError)
  })
  it('the current cluster: the default until one is chosen; listeners hear a change once, after the render', async () => {
    expect(currentCluster()).toBe('acme-lab')
    const heard = []
    const off = onClusterChange((c) => heard.push(c))
    setCurrentCluster('lab2')
    setCurrentCluster('lab2')
    expect(heard).toEqual([])
    await Promise.resolve()
    expect(heard).toEqual(['lab2'])
    expect(currentCluster()).toBe('lab2')
    off()
  })
})

describe('the API base follows the cluster at call time; no call can go to another cluster', () => {
  const recorder = () => {
    const urls = []
    const fetch = async (url) => { urls.push(url); return { ok: true, status: 200, type: 'basic', json: async () => ({ data: [], fetched_at: 1, stale: false }) } }
    return { urls, fetch }
  }
  it('reads', async () => {
    const r = recorder()
    const pve = createPveAdapter({ fetch: r.fetch })
    await pve.getNodes()
    setCurrentCluster('lab2')
    await pve.getNodes()
    const fixed = createPveAdapter({ fetch: r.fetch, cluster: 'edge' })
    await fixed.getNodes()
    expect(r.urls).toEqual(['/api/v1/clusters/acme-lab/nodes', '/api/v1/clusters/lab2/nodes', '/api/v1/clusters/edge/nodes'])
  })
  it('the cluster view routes', async () => {
    const r = recorder()
    const pve = createPveAdapter({ fetch: r.fetch, cluster: 'lab2' })
    await pve.getClusterRrd('week')
    await expect(pve.getClusterRrd('month')).rejects.toThrow(TypeError)
    expect(r.urls).toEqual(['/api/v1/clusters/lab2/cluster/rrd?timeframe=week'])
  })
  it('writes, the CSV link and the console URL', async () => {
    const calls = []
    const fetch = async (url) => { calls.push(url); return { ok: true, status: 202, type: 'basic', json: async () => ({ upid: 'u', node: 'lab-a' }) } }
    setCurrentCluster('lab2')
    const ops = createOpsClient({ fetch })
    await ops.power('lab-a', 201, { action: 'start' })
    expect(calls).toEqual(['/api/v1/clusters/lab2/vms/lab-a/201/power'])
    expect(ops.activityCsvUrl({ node: 'lab-a' })).toBe('/api/v1/clusters/lab2/activity.csv?node=lab-a')
    expect(new URL(ops.consoleUrl('lab-a', 201, { port: 5900, ticket: 't' }).replace(/^ws/, 'http')).pathname)
      .toBe('/api/v1/clusters/lab2/vms/lab-a/201/console/ws')
    const pinned = createOpsClient({ fetch, cluster: 'acme-lab' })
    await pinned.power('node2', 218, { action: 'start' })
    expect(calls[1]).toBe('/api/v1/clusters/acme-lab/vms/node2/218/power')
  })
})

describe('registry helpers', () => {
  const rows = [
    { id: 'acme-lab', state: 'ok', reachable: true, summary: { quorate: true } },
    { id: 'lab2', state: 'ok', reachable: true, summary: { quorate: false } },
    { id: 'edge', state: 'ok', reachable: false, summary: null },
    { id: 'dup', state: 'duplicate', reachable: true, error: 'same Proxmox cluster as acme-lab' },
    { id: 'bad', state: 'misconfigured', reachable: false },
  ]
  it('health and the sentence for a cluster that cannot be shown', () => {
    expect(rows.map(clusterHealth)).toEqual(['ok', 'down', 'down', 'warn', 'warn'])
    expect(rows.map(clusterProblem)).toEqual([null, null, 'Unreachable: no endpoint answered', 'Duplicate: same Proxmox cluster as acme-lab', 'Misconfigured: its token or CA file cannot be read'])
  })
  it('orders by the API\'s attention list', () => {
    expect(byAttention({ data: rows, attention: ['edge', 'bad', 'dup', 'lab2', 'acme-lab'] }).map((r) => r.id)).toEqual(['edge', 'bad', 'dup', 'lab2', 'acme-lab'])
  })
})

describe('search across clusters', () => {
  const guests = [{ vmid: 201, name: 'build1', node: 'lab-a', status: 'running', type: 'qemu', tags: 'ci' }]
  const nodes = [{ node: 'lab-a', status: 'online' }]
  it('another cluster\'s results link to its own pages and say which cluster they are in', () => {
    const idx = buildIndex({ guests, nodes, storageConfig: [] }, { cid: 'lab2', name: 'lab2', show: true, others: true })
    const g = idx.find((i) => i.kind === 'guest')
    expect(g).toMatchObject({ to: '/c/lab2/guests/201', cluster: 'lab2', key: 'lab2:g201' })
    expect(g.sub).toMatch(/ · lab2$/)
    expect(idx.find((i) => i.kind === 'node')).toMatchObject({ to: '/c/lab2/nodes/lab-a', cluster: 'lab2' })
    expect(idx.some((i) => i.kind === 'page')).toBe(false)  // the pages come once, from the cluster being looked at
  })
  it('with one cluster nothing changes: no cluster on the results', () => {
    const idx = buildIndex({ guests, nodes, storageConfig: [] })
    expect(idx.find((i) => i.kind === 'guest')).toMatchObject({ to: '/guests/201', sub: 'VM 201 · lab-a · running' })
    expect(idx.some((i) => i.kind === 'page')).toBe(true)
  })
})
