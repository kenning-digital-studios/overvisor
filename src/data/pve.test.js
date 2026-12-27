// SPDX-License-Identifier: AGPL-3.0-or-later
// LIVE-01: the pve adapter against a mocked fetch: routes, unwrapping, and every error state.
// CLU-01: every call goes to /api/v1/clusters/<the cluster being looked at>/ (acme-lab until one is chosen).
import { readFileSync } from 'node:fs'
import { beforeEach, describe, expect, it } from 'vitest'
import { getLiveStatus, resetLiveStatus } from './liveStatus'
import { ApiError, createPveAdapter } from './pve'

const fx = (name) => JSON.parse(readFileSync(new URL(`../../fixtures/acme-lab/${name}.json`, import.meta.url)))
const capture = JSON.parse(readFileSync(new URL('../../fixtures/acme-lab/metrics.json', import.meta.url)))

/** A fetch that answers from a table of path -> { status, body } (or a function), recording every call. */
function mockFetch(table) {
  const calls = []
  const fn = async (url, init) => {
    calls.push({ url, init })
    let a = typeof table === 'function' ? table(url) : table[url]
    if (a instanceof Error) throw a
    if (!a) a = { status: 404, body: { detail: 'Not Found' } }
    if (a.type === 'opaqueredirect') return { type: 'opaqueredirect', status: 0, ok: false, json: async () => { throw new SyntaxError('no body') } }
    return {
      type: 'basic', status: a.status ?? 200, ok: (a.status ?? 200) < 300,
      json: async () => (a.raw !== undefined ? JSON.parse(a.raw) : a.body),
    }
  }
  fn.calls = calls
  return fn
}
const env = (data, extra = {}) => ({ status: 200, body: { data, fetched_at: 1765584000.5, stale: false, ...extra } })

beforeEach(() => resetLiveStatus())

describe('routes', () => {
  const table = {
    '/api/v1/clusters/acme-lab/cluster/resources': env(fx('cluster_resources')),
    '/api/v1/clusters/acme-lab/cluster/status': env(fx('cluster_status')),
    '/api/v1/clusters/acme-lab/cluster/ha/status': env(fx('ha_status')),
    '/api/v1/clusters/acme-lab/cluster/ha/rules': env(fx('ha_rules')),
    '/api/v1/clusters/acme-lab/nodes': env([{ node: 'node2', status: 'online' }]),
    '/api/v1/clusters/acme-lab/storage/config': env(fx('storage_cfg')),
    '/api/v1/clusters/acme-lab/nodes/node4/storage': env(fx('storage_node4')),
    '/api/v1/clusters/acme-lab/vms/node2/218': env({ config: fx('vm218_config'), status: fx('vm218_status'), snapshots: fx('vm218_snapshots') }),
    '/api/v1/clusters/acme-lab/vms/node2/218/rrd?timeframe=day': env(fx('vm218_rrd_hour')),
    '/api/v1/clusters/acme-lab/vms/node2/218/rrd?timeframe=week': env([]),
    '/api/v1/clusters/acme-lab/live': env({ cluster_resources: capture.cluster_resources, guests: capture.guests, nodes: capture.nodes }),
    '/api/v1/clusters/acme-lab/remotes': env([]),
    '/api/v1/clusters/acme-lab/meta': { status: 200, body: { version: '2026.10.05-1', ref: 'a'.repeat(40), endpoint_in_use: 'https://10.20.0.22:8006', pve_version: '9.3.1', fetched_at: 1765584000.5, stale: false } },
  }
  const fetch = mockFetch(table)
  const pve = createPveAdapter({ fetch })

  it('each FleetReader method reads its one route and unwraps data', async () => {
    expect(await pve.getClusterResources()).toEqual(fx('cluster_resources'))
    expect(await pve.getClusterStatus()).toEqual(fx('cluster_status'))
    expect(await pve.getHaStatus()).toEqual(fx('ha_status'))
    expect(await pve.getHaRules()).toEqual(fx('ha_rules'))
    expect(await pve.getNodes()).toEqual([{ node: 'node2', status: 'online' }])
    expect(await pve.getStorageConfig()).toEqual(fx('storage_cfg'))
    expect(await pve.getStorage('node4')).toEqual(fx('storage_node4'))
    expect((await pve.getVm('node2', 218)).config.name).toBe(fx('vm218_config').name)
    expect(await pve.getVmRrd('node2', 218, 'day')).toHaveLength(fx('vm218_rrd_hour').length)
    expect(await pve.getRemotes()).toEqual([])
  })

  it('an empty RRD series is "not available" (null)', async () => {
    expect(await pve.getVmRrd('node2', 218, 'week')).toBeNull()
  })

  it('getLiveMetrics has the fixtures shape, "at" from fetched_at', async () => {
    const live = await pve.getLiveMetrics()
    expect(live.at).toBe(1765584000.5)
    expect(live.label).toBe('live')
    expect(Object.keys(live.guests)).toEqual(Object.keys(capture.guests))
    expect(live.nodes.node1.rrd_hour.length).toBeGreaterThan(30)
    expect(live.resources).toEqual(capture.cluster_resources)
  })

  it('getMeta reports fetched_at for the "N s ago" label', async () => {
    expect((await pve.getMeta()).pve_version).toBe('9.3.1')
    expect(getLiveStatus()).toEqual({ state: 'live', fetchedAt: 1765584000.5, message: null })
  })

  it('same origin, GET, cookies only for this origin, no redirects followed, no cache', () => {
    for (const { url, init } of fetch.calls) {
      expect(url.startsWith('/api/v1/clusters/acme-lab/')).toBe(true)
      expect(init).toMatchObject({ method: 'GET', credentials: 'same-origin', redirect: 'manual', cache: 'no-store' })
    }
  })

  it('refuses to build a path from a bad node, VMID or timeframe (nothing is sent)', async () => {
    const before = fetch.calls.length
    await expect(pve.getStorage('../access')).rejects.toThrow(TypeError)
    await expect(pve.getVm('node2', 99)).rejects.toThrow(TypeError)
    await expect(pve.getVm('node2', 1e9)).rejects.toThrow(TypeError)
    await expect(pve.getVm('node2', '218')).rejects.toThrow(TypeError)
    await expect(pve.getVmRrd('node2', 218, 'year')).rejects.toThrow(TypeError)
    expect(fetch.calls.length).toBe(before)
  })
})

describe('error states', () => {
  const failing = (answer) => createPveAdapter({ fetch: mockFetch(() => answer) })
  const cases = [
    ['503: cluster unreachable', { status: 503, body: { error: 'cluster_unreachable' } }, 'unreachable', 'unreachable', 'Cluster unreachable'],
    ['502 pve_unauthorized (Proxmox 401)', { status: 502, body: { error: 'pve_unauthorized', upstream_status: 401 } }, 'unauthorized', 'unauthorized', 'Not authorised: Proxmox refused the read-only token (401)'],
    ['502 pve_unauthorized (Proxmox 403)', { status: 502, body: { error: 'pve_unauthorized', upstream_status: 403 } }, 'unauthorized', 'unauthorized', 'Not authorised: Proxmox refused the read-only token (403)'],
    ['403 from the gate', { status: 403, body: { error: 'forbidden' } }, 'forbidden', 'unauthorized', 'Not authorised to read from overvisor-api'],
    ['401 from oauth2-proxy (session ended)', { status: 401, raw: '<html>' }, 'signed_out', 'signed_out', 'Signed out: reload the page to sign in again'],
    ['a redirect (session ended)', { type: 'opaqueredirect' }, 'signed_out', 'signed_out', 'Signed out: reload the page to sign in again'],
    ['502 pve_error', { status: 502, body: { error: 'pve_error', upstream_status: 400 } }, 'upstream', 'error', 'Proxmox answered with an error (400)'],
    ['500 from the API', { status: 500, raw: 'Internal Server Error' }, 'upstream', 'error', 'Proxmox answered with an error'],
    ['200 that is not JSON (e.g. the SPA shell)', { status: 200, raw: '<!doctype html>' }, 'invalid', 'error', 'Unexpected answer from overvisor-api'],
    ['504 container_no_answer: the container is named, not the cluster', { status: 504, body: { error: 'container_no_answer', detail: 'Proxmox does not answer for ci1 at the moment. A task may hold it: try again when the task has ended' } },
      'no_answer', 'loading', 'Proxmox does not answer for ci1 at the moment. A task may hold it: try again when the task has ended'],
    ['network failure', new TypeError('Failed to fetch'), 'network', 'error', 'Cannot reach overvisor-api'],
  ]
  for (const [name, answer, kind, state, message] of cases) {
    it(name, async () => {
      const err = await failing(answer).getClusterResources().catch((e) => e)
      expect(err).toBeInstanceOf(ApiError)
      expect(err.kind).toBe(kind)
      expect(err.message).toBe(message)
      expect(getLiveStatus().state).toBe(state)
    })
  }

  it('400 and 404 are per-request: the live state is unchanged', async () => {
    const ok = createPveAdapter({ fetch: mockFetch(() => env([])) })
    await ok.getClusterResources()
    const err = await failing({ status: 400, body: { error: 'bad_request' } }).getStorage('node9').catch((e) => e)
    expect(err.kind).toBe('bad_request')
    expect(getLiveStatus().state).toBe('live')
  })

  it('a backup server that does not answer, or an old answer about it, says nothing about the cluster', async () => {
    await createPveAdapter({ fetch: mockFetch(() => env([])) }).getClusterResources()
    const err = await failing({ status: 503, body: { error: 'cluster_unreachable' } }).getBackupCopies().catch((e) => e)
    expect(err.kind).toBe('unreachable')
    expect(getLiveStatus().state).toBe('live')
    const old = createPveAdapter({ fetch: mockFetch(() => env({ configured: false }, { stale: true })) })
    expect(await old.getBackupCopies()).toMatchObject({ configured: false, stale: true })
    expect(getLiveStatus().state).toBe('live')
  })

  it('getVm: 404 means not available (null), not an error', async () => {
    expect(await failing({ status: 404, body: { error: 'not_found' } }).getVm('node2', 4242)).toBeNull()
  })

  it('a stale answer is served and marks the state stale; a fresh one clears it', async () => {
    const stale = createPveAdapter({ fetch: mockFetch(() => env([{ id: 'x' }], { stale: true })) })
    expect(await stale.getClusterResources()).toEqual([{ id: 'x' }])
    expect(getLiveStatus().state).toBe('stale')
    await createPveAdapter({ fetch: mockFetch(() => env([])) }).getClusterResources()
    expect(getLiveStatus().state).toBe('live')
  })
})
