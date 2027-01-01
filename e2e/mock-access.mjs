// SPDX-License-Identifier: AGPL-3.0-or-later
// Roles per cluster, as the API answers them (api/README.md, "Roles per cluster"): what comes before every other route of the mock, and what
// is put into the answers after it. Off until /__mock/access?roles=acme-lab:admin,lab2:viewer[&global=1] says who this session is where; a
// cluster that is not named is one without a role, and roles= is a person without any. global=1: admin everywhere, who gets the groups, and with &names=1 the names that site.json gives them.
const UNKNOWN = { status: 404, body: { error: 'not_found', detail: 'unknown cluster' } }
export const GROUPS = {
  'acme-lab': null,
  lab2: { view: ['lab2-viewers', '00000000-0000-0000-0000-0000000000b7'], admin: ['lab2-admins'] },
  edge: { view: [], admin: ['edge-admins'] },
}
export const GROUP_NAMES = { '00000000-0000-0000-0000-0000000000b7': 'Lab night shift', 'lab2-admins': 'Lab admins' }
const ORDER = ['acme-lab', 'lab2', 'edge']

export function createAccess({ ME }) {
  const mine = (S) => ORDER.filter((c) => S.access[c])
  const of = (url) => /^\/api\/v1\/clusters\/([^/]+)/.exec(url.pathname)?.[1] ?? null
  const listed = (url) => ['/api/v1/clusters', '/api/v1/site', '/api/v1/attention'].includes(url.pathname)

  /** The refusal, or null; then the session has the role of the cluster asked. */
  function before(S, req, url) {
    if (!S.access) return null
    const cid = of(url) ?? 'acme-lab'
    const path = url.pathname.replace(/^\/api\/v1(?:\/clusters\/[^/]+)?/, '')
    if (!mine(S).length) {
      if (url.pathname === '/api/v1/me') return { status: 200, body: { ...ME.none, writes: false, no_role: 'None of your groups has a role here.' } }
      return of(url) && path === '/me' ? UNKNOWN : { status: 403, body: { error: 'forbidden', detail: 'Needs overvisor-users' } }
    }
    if (listed(url)) return null
    if (!S.access[cid]) return UNKNOWN
    S.role = S.access[cid]
    return req.method !== 'GET' && S.role !== 'admin' && path !== '/pve-signin' ? { status: 403, body: { error: 'forbidden', detail: `Needs admin on ${cid}` } } : null
  }

  function after(S, req, url, status, body) {
    if (!S.access) return body
    const cid = of(url) ?? 'acme-lab'
    if (status === 403 && body?.detail === 'Needs overvisor-admins') return { ...body, detail: `Needs admin on ${cid}` }
    if (status !== 200) return body
    const seen = mine(S)
    if (url.pathname === '/api/v1/site') return { ...body, default_cluster: seen[0] ?? null }
    if (url.pathname === '/api/v1/clusters') {
      const has = (id) => !!S.access[id]
      const data = body.data.filter((c) => has(c.id)).map((c) => ({ ...c, role: S.access[c.id], default: c.id === seen[0], ...(c.summary && seen.length < ORDER.length ? { alerts_hidden: true } : {}), ...(S.globalAdmin ? { access: GROUPS[c.id] } : {}) }))
      return { ...body, ...(S.globalAdmin && S.groupNames ? { group_names: GROUP_NAMES } : {}), data, default: seen[0], order: body.order.filter(has), attention: body.attention.filter(has) }
    }
    if (/\/me$/.test(url.pathname) && seen.length) return { ...body, user: ME.admin.user, name: ME.admin.name, roles: ME[S.access[cid]].roles }
    const hidden = seen.length < ORDER.length
    if (hidden && /\/alerts$/.test(url.pathname)) return { ...body, data: body.data.filter((a) => a.target), hidden: true }
    if (hidden && /\/cluster\/overview$/.test(url.pathname)) return { ...body, data: { ...body.data, alerts: { ...body.data.alerts, hidden: true } } }
    // fixed texts, and a server whose datastores are all another cluster's
    if (hidden && /\/cluster\/backup-copies$/.test(url.pathname) && body.data.configured) {
      const [first] = body.data.servers
      return { ...body, data: { ...body.data, errors: [{ location: 'pbs-a/copy-s3', error: 'Not everything could be read' }],
        servers: [...body.data.servers, { ...first, id: 'pbs-z', name: 'Backup server Z', datastores: [], syncs: [] }] } }
    }
    return body
  }

  function hook(S, query) {
    S.access = Object.fromEntries((query.get('roles') ?? '').split(',').filter(Boolean).map((r) => r.split(':')))
    S.globalAdmin = query.get('global') === '1'
    S.groupNames = query.get('names') === '1'
    S.calls.length = 0
    return { access: S.access, global: S.globalAdmin }
  }
  return { before, after, hook }
}
