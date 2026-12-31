// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { getAttention } from '../data/pve'
import { SHOW, guestRows } from './backupCopies'
import CASES from './attention.cases.json'
import { storageState } from './health'
import { behind, updateRows } from './updates'
import { SOURCES, attentionList, partsText, pathOf, plain } from './attention'

const NOW = 1791188200
const cluster = (id, more = {}) => ({ id, name: id, state: 'ok', reachable: true, summary: { quorate: true }, ...more })
const registry = (...data) => ({ data, attention: data.map((c) => c.id) })
const checked = (ids, over = {}) => ids.flatMap((cluster) => SOURCES.map((source) => ({ cluster, source, state: 'ok', at: NOW, why: null, ...over[`${cluster}/${source}`] })))
const item = (cluster, more = {}) => ({ cluster, kind: 'alert', level: 'watch', text: 'DiskSlow', where: { type: 'node', name: 'node1', vmid: null, count: 1 }, since: NOW - 60, to: `/c/${cluster}/nodes/node1`, ...more })
const answer = (items, parts, more = {}) => ({ data: { items, checked: parts }, fetched_at: NOW, stale: false, ...more })
const two = registry(cluster('acme-lab'), cluster('lab2'))
const ids = ['acme-lab', 'lab2']

describe('nothing needs attention', () => {
  const fine = (parts, reg = two, more = {}) => attentionList(answer([], parts, more), reg).fine
  it('only when every source of every cluster is ok or off', () => {
    expect(fine(checked(ids))).toBe(true)
    expect(fine(checked(ids, { 'lab2/alerts': { state: 'off' } }))).toBe(true)
    for (const source of SOURCES) for (const state of ['old', 'unknown', 'fine?', null]) expect(fine(checked(ids, { [`lab2/${source}`]: { state } })), `${source} ${state}`).toBe(false)
  })
  it('not when a source or a cluster is not named, or there is no cluster', () => {
    expect(fine(checked(ids).slice(1))).toBe(false)
    expect(fine(checked(['acme-lab']))).toBe(false)
    expect(fine([], registry())).toBe(false)
  })
  it('not when a row or a source of a cluster without a card was left out', () => {
    expect(fine(checked([...ids, 'edge']))).toBe(false)
    expect(attentionList(answer([item('edge')], checked(ids)), two)).toMatchObject({ fine: false, dropped: true, rows: [] })
    expect(attentionList(answer([], checked(ids)), two).dropped).toBe(false)
  })
  it('not when the answer is an old one, alerts were kept back, or the card says a problem', () => {
    expect(fine(checked(ids), two, { stale: true })).toBe(false)
    expect(fine(checked(ids), registry(cluster('acme-lab', { alerts_hidden: true }), cluster('lab2')))).toBe(false)
    const l = attentionList(answer([], checked(ids)), registry(cluster('acme-lab'), cluster('lab2', { summary: { quorate: false } })))
    expect([l.fine, partsText(l.unknown)]).toEqual([false, 'lab2 cluster (No quorum)'])
    const m = attentionList(answer([], checked(ids)), registry(cluster('acme-lab', { summary: { quorate: true, alerts: 1 } }), cluster('lab2', { summary: { quorate: true, guests: { ha_errors: 2 } } })))
    expect([m.fine, partsText(m.unknown)]).toEqual([false, 'acme-lab alerts (1 firing); lab2 cluster (HA errors: 2)'])
  })
})

describe('the rows', () => {
  it('of a cluster that is not in the list of clusters: no row, no source, no number', () => {
    const l = attentionList(answer([item('acme-lab'), item('edge')], checked([...ids, 'edge'], { 'edge/backups': { state: 'unknown' } }), { data: { items: [item('acme-lab'), item('edge')], checked: checked([...ids, 'edge'], { 'edge/backups': { state: 'unknown' } }), more: 300 } }), two)
    expect(JSON.stringify(l)).not.toContain('edge')
    expect([l.rows.length, l.total, l.unknown.length, l.dropped]).toEqual([1, 1, 0, true])
  })
  it('order and count the cards: the clusters as the rows name them, then the others', () => {
    const three = registry(cluster('acme-lab'), cluster('lab2'), cluster('edge'))
    const l = attentionList(answer([item('edge', { level: 'act' }), item('lab2'), item('edge')], checked([...ids, 'edge'])), three)
    expect(l.clusters.map((c) => c.id)).toEqual(['edge', 'lab2', 'acme-lab'])
    expect(Object.fromEntries(l.levels)).toEqual({ 'acme-lab': { act: 0, watch: 0 }, lab2: { act: 0, watch: 1 }, edge: { act: 1, watch: 1 } })
  })
  it('say where, how many, and since when only if a source says it', () => {
    const of = (where, since = null) => { const [r] = attentionList(answer([item('acme-lab', { where, since })], checked(ids)), two).rows; return [r.where, r.since] }
    expect(of({ type: 'guest', name: 'shop1', vmid: 218, count: 1 }, NOW)).toEqual(['shop1 (218)', NOW])
    expect(of({ type: 'guest', name: 'jobs1, shop1', vmid: null, count: 2 })[0]).toBe('jobs1, shop1')
    expect(of({ type: 'guest', name: null, vmid: null, count: 3 })[0]).toBe('3 guests')
    expect(of({ type: 'guest', name: null, vmid: 218, count: 1 })[0]).toBe('Guest 218')
    expect(of({ type: 'cluster', name: 'acme-lab', vmid: null, count: 1 })[0]).toBe('Cluster')
    for (const [where, since] of [[null, 'yesterday'], [{ type: 'constructor' }, 1e300], [{}, -1]]) expect(of(where, since)).toEqual(['Cluster', null])
  })
  it('of a cluster whose pages cannot be opened are no link', () => {
    const [r] = attentionList(answer([item('lab2', { to: '/c/lab2' })], checked(ids)), registry(cluster('acme-lab'), cluster('lab2', { reachable: false }))).rows
    expect(r.to).toBeNull()
  })
})

it('a link leads to a page of its own cluster and nowhere else', () => {
  const good = ['/c/lab2', '/c/lab2/nodes/node1', '/c/lab2/nodes?view=updates', '/c/lab2/guests/210', '/c/lab2/guests/210/backups', '/c/lab2/storage?q=san-vm', '/c/lab2/storage?name=local&node=node1', '/c/lab2/backups?show=late', '/c/lab2/jobs/0123456789abcdef', '/c/lab2/ha']
  for (const to of good) expect(pathOf(to, 'lab2')).toBe(to)
  expect(pathOf('/storage?q=san-vm', 'lab2')).toBe('/c/lab2/storage?q=san-vm')
  for (const to of [null, 7, '', '/', '/clusters', '//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)', '/c/acme-lab/nodes', '/c/lab2/../acme-lab', '/c/lab2/nowhere', '/c/lab2/jobs/x', '/c/lab2/nodes/a b', '/c/lab2\n']) expect(pathOf(to, 'lab2'), String(to)).toBeNull()
})

it('a text of others is one line, cut, without invisible and direction characters', () => {
  expect(plain('a\u202Eb\u0000\u200B\n  c\u2028d')).toBe('ab c d')
  expect(plain('<b>x</b>')).toBe('<b>x</b>')
  expect(plain('x'.repeat(100))).toBe(`${'x'.repeat(79)}…`)
  expect([plain(null), plain({}), plain(7)]).toEqual(['', '', ''])
})

it('what was not read is named by cluster', () => {
  const none = Object.fromEntries(SOURCES.map((s) => [`lab2/${s}`, { state: 'unknown', why: 'no answer' }]))
  const l = attentionList(answer([], checked(ids, { ...none, 'acme-lab/backups': { state: 'unknown', why: 'no answer' }, 'acme-lab/updates': { state: 'unknown' }, 'acme-lab/storage': { state: 'unknown', why: 'no answer' } })), two)
  expect(partsText(l.unknown)).toBe('acme-lab storage, backups (no answer), updates; lab2 (no answer)')
})

describe('GET /api/v1/attention', () => {
  const read = (status, body) => getAttention({ fetch: async () => ({ ok: status < 400, status, type: 'basic', json: async () => body }) })
  it('an answer that is not understood is an error, not an empty list', async () => {
    const good = answer([item('lab2')], [])
    expect(await read(200, good)).toBe(good)
    for (const body of [{}, { data: [] }, { data: { items: [] } }, { data: { items: [null], checked: [] } }, { data: { items: [{ cluster: 'lab2' }], checked: [] } }]) await expect(read(200, body)).rejects.toMatchObject({ kind: 'invalid' })
    await expect(read(404, { detail: 'Not Found' })).rejects.toMatchObject({ kind: 'not_found' })
  })
})

it('Backups: the filters that a row opens', () => {
  const g = (vmid, more) => ({ vmid, name: `g${vmid}`, node: 'node1', type: 'qemu', template: false, count: 1, late: false, last: { ctime: NOW, verified: 'ok' }, jobs: ['a'], covered: true, ...more })
  const d = { known: true, hours: 26, jobs: [], jobs_known: true, errors: [], deleted: [], at: NOW, guests: [g(1), g(2, { late: true }), g(3, { last: null }), g(4, { last: { ctime: NOW, verified: 'failed' } }), g(5, { template: true, last: null })] }
  const of = (show, more) => guestRows({ ...d, ...more }, null, { show }).map((x) => x.vmid).sort()
  expect(Object.keys(SHOW).map((k) => of(k))).toEqual([[2, 3], [4]])
  expect(of('late', { known: false })).toEqual([])
  expect(of(null)).toHaveLength(5)
})

it('the example of an answer that the API is tested with', () => {
  const body = JSON.parse(readFileSync(new URL('../../api/tests/attention.example.json', import.meta.url), 'utf8'))
  const l = attentionList(body, registry(cluster('lab3', { reachable: false }), cluster('acme-lab'), cluster('lab2')))
  expect(l.rows).toHaveLength(body.data.items.length)
  expect(l.rows.filter((r) => !r.to).map((r) => r.cluster)).toEqual(['lab3'])
  expect(l.rows.find((r) => r.text.startsWith('3 guests')).where).toBe('jobs1, shop1, web1')
  expect(l.total).toBe(body.data.items.length + (body.data.more ?? 0))
  expect(partsText(l.unknown)).toContain('lab3 cluster, alerts, storage, backups, updates (Unreachable: no endpoint answered)')
  expect(l.fine).toBe(false)
})

describe('the limits, as the API has them', () => {
  it.each(CASES.storage)('storage $used of $total: $state', ({ state, ...s }) => expect(storageState(s).state).toBe(state))
  it.each(CASES.behind)('versions $versions', (c) => expect(behind(c.versions)).toEqual(c.behind))
  it.each(CASES.lists)('lists refreshed at $at, ok $ok: $state', ({ now, at, ok, state }) => {
    const [{ refreshed: r }] = updateRows({ nodes: [{ node: 'node1', online: true, refreshed: { at, ok } }] }, now)
    expect(r.fresh ? 'fresh' : { warn: 'old', bad: 'failed', unknown: 'unknown' }[r.chip.tone]).toBe(state)
  })
})
