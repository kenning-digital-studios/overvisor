// SPDX-License-Identifier: AGPL-3.0-or-later
// GET /api/v1/attention of the mock: one list for each case (/__mock/attention?case=<name>), of the clusters that the session sees.
// `today` is what the example clusters have: edge does not answer, acme-lab has an alert and a guest without a backup.
const SOURCES = ['cluster', 'alerts', 'storage', 'backups', 'updates', 'jobs']
export const HOSTILE = '<img src=x onerror="window.hit=1"> \u202Egnp.exe'
const CASES = ['today', 'kinds', 'none', 'one', 'nine', 'many', 'unchecked', 'old', 'hostile', 'older', 'failed', 'slow', 'garbled']

export function createAtt01({ fetchedAt, registry }) {
  function items(name, at) {
    const row = (cluster, kind, level, text, where, to, since = null) => ({ cluster, kind, level, text, where: { type: 'cluster', name: null, vmid: null, count: 1, ...where }, since, to: to && `/c/${cluster}${to}` })
    const edge = row('edge', 'unreachable', 'act', 'Unreachable: no endpoint answered', { name: 'edge' }, null)
    const alert = row('acme-lab', 'alert', 'watch', 'ClusterNPlusOneNotMet', { type: 'guest', name: 'shop1', vmid: 218 }, '/guests/218', at - 7200)
    const backup = row('acme-lab', 'backup', 'watch', '2 guests have no recent backup', { type: 'guest', name: 'license1, render1', count: 2 }, '/backups?show=late', at - 200000)
    if (name === 'kinds') {
      return [edge,
        row('acme-lab', 'node_offline', 'act', 'Node offline', { type: 'node', name: 'node3' }, '/nodes/node3'),
        row('acme-lab', 'storage_full', 'act', 'Storage 93 % full', { type: 'storage', name: 'san-vm' }, '/storage?name=san-vm'), alert, backup,
        row('acme-lab', 'backup', 'watch', '1 newest backup failed its verification', { type: 'guest', name: 'helpdesk1', vmid: 236 }, '/backups?show=unverified'),
        row('acme-lab', 'updates', 'watch', 'Packages wait on 2 nodes', { type: 'node', name: 'node1, node2', count: 2 }, '/nodes?view=updates'),
        row('lab2', 'reboot', 'watch', 'Reboot pending: a newer kernel is installed', { type: 'node', name: 'lab-a' }, '/nodes?view=updates')]
    }
    if (name === 'one') return [alert]
    if (name === 'nine' || name === 'many') return Array.from({ length: name === 'nine' ? 9 : 200 }, (_, i) => row(i % 2 ? 'lab2' : 'acme-lab', 'alert', i < 3 ? 'act' : 'watch', `ExampleAlert${i + 1}`, { type: 'node', name: i % 2 ? 'lab-a' : 'node1' }, i % 2 ? '/nodes/lab-a' : '/nodes/node1', at - 60 * i))
    if (name === 'hostile') return [row('acme-lab', 'alert', 'act', HOSTILE, { type: 'guest', name: HOSTILE, vmid: 218 }, '/guests/218'), { ...alert, text: 'W'.repeat(5000), to: 'https://elsewhere.example/' }]
    return ['none', 'unchecked', 'old'].includes(name) ? [] : [edge, alert, backup]
  }

  /** { status, body, wait? }: the answer, and how long it takes. */
  function handle(S) {
    const name = S.attention ?? 'today'
    if (name === 'older') return { status: 404, body: { detail: 'Not Found' } }
    if (name === 'failed') return { status: 500, body: { error: 'internal' } }
    if (name === 'garbled') return { status: 200, body: { data: [] } }
    const at = Math.floor(fetchedAt())
    const seen = registry(S).data.map((c) => c.id).filter((c) => !S.access || S.access[c])
    const state = (cluster, source) => {
      if (cluster === 'edge' && !['none', 'one'].includes(name)) return source === 'cluster' ? {} : { state: 'unknown', at: null, why: 'no answer' }
      if (cluster === 'lab2' && source === 'alerts') return { state: 'off', at: null }
      if (cluster === 'lab2' && source === 'backups' && name === 'unchecked') return { state: 'unknown', at: null, why: 'no answer' }
      if (cluster === 'lab2' && source === 'updates' && name === 'old') return { state: 'old', at: at - 3000 }
      return source === 'backups' ? { at: at - 240 } : {}
    }
    const rows = items(name, at).filter((i) => seen.includes(i.cluster))
    const data = { items: rows, checked: seen.flatMap((cluster) => SOURCES.map((source) => ({ cluster, source, state: 'ok', at, why: null, ...state(cluster, source) }))) }
    return { status: 200, body: { data: name === 'many' ? { ...data, more: 112 } : data, fetched_at: at, stale: name === 'old' }, wait: name === 'slow' ? 4000 : 0 }
  }
  /** GET /clusters beside it: where the list has nothing, the cards have no alert either. */
  const cards = (S, body) => (['none', 'unchecked', 'old'].includes(S.attention)
    ? { ...body, data: body.data.map((c) => (c.summary ? { ...c, summary: { ...c.summary, alerts: 0, n1_alerts: { count: 0, lines: [] } } } : c)) } : body)
  function hook(S, query) {
    const name = query.get('case')
    if (!CASES.includes(name)) throw new Error(`no such case: ${name}`)
    S.attention = name
    return { case: name }
  }
  return { cards, handle, hook }
}
