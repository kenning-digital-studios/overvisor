// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// The Deploy-from-template form (PROV-01): defaults from the template, and the request body it makes. Pure.
import { MAX_SSH_KEYS, ciuserProblem, nameserversProblem, searchdomainsProblem, sshKeyProblem } from './inputs'
import { DNS_LABEL_RE, POOL_RE, TAG_RE, addressErrors, expandNames } from './prov'

/** A default name pattern from the template's name: "debian-13-template" → "debian-13-{n}". */
export function patternFor(name) {
  const base = String(name ?? 'vm').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/-?(cloud-?init|template|tmpl|golden|base)-?/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '')
  return `${(base || 'vm').slice(0, 50)}-{n}`
}

/** @param {any} t the template summary from GET /templates */
export function initialDeploy(t) {
  return {
    count: '1', naming: 'pattern', pattern: patternFor(t?.name), first: '1', list: '',
    target: 'auto', full: true, storage: '', pool: '',
    ciOn: !!t?.cloudinit, user: t?.ciuser ?? '', pasted: '', saved: /** @type {string[]} */ ([]),
    ipMode: 'dhcp', ip: '', gw: '', nameserver: '', searchdomain: '',
    cores: '', memory: '', growDisk: t?.disks?.[0]?.slot ?? '', growGb: '',
    haOn: false, haRule: '', start_after: true, tags: '',
  }
}

const int = (s) => (/^\d+$/.test(String(s).trim()) ? Number(String(s).trim()) : NaN)

/** The pasted keys, one per line (blank lines and # comments skipped). */
export const pastedKeys = (text) => String(text ?? '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))

/**
 * The POST /templates/{node}/{vmid}/deploy body, or the errors to fix.
 * @param {any} f @param {any} t the template summary @param {{ names: Set<string>, savedKeys: Array<{id: string, sshkey: string}> }} ctx
 */
export function toDeployBody(f, t, ctx) {
  /** @type {Array<{field: string, msg: string}>} */
  const errors = []
  const err = (field, msg) => errors.push({ field, msg })
  const count = int(f.count)
  if (!(count >= 1 && count <= 10)) err('dep-count', 'How many: 1 to 10')
  /** @type {Record<string, any>} */
  const body = { count, target_node: f.target, full: !!f.full, start_after: !!f.start_after }
  let names = []
  if (f.naming === 'pattern') {
    const p = f.pattern.trim()
    if ((p.match(/\{n\}/g) ?? []).length !== 1) err('dep-pattern', 'Name pattern: put {n} in it once, where the number goes')
    else {
      body.name_pattern = p
      const first = int(f.first)
      if (!(first >= 0 && first <= 99999)) err('dep-first', 'First number: 0 to 99999')
      else if (first !== 1) body.first = first
      names = count >= 1 ? expandNames(count, null, p, Number.isNaN(first) ? 1 : first) : []
    }
  } else {
    names = f.list.split(/[\s,]+/).filter(Boolean)
    if (names.length !== count) err('dep-names', `Names: ${names.length} given for ${Number.isNaN(count) ? '?' : count} VMs`)
    body.names = names
  }
  for (const n of names) {
    if (!DNS_LABEL_RE.test(n)) { err(f.naming === 'pattern' ? 'dep-pattern' : 'dep-names', `Name ${n}: letters, digits and -, not at either end, at most 63`); break }
  }
  const lower = names.map((n) => n.toLowerCase())
  if (new Set(lower).size !== lower.length) err('dep-names', 'Names: a name repeats')
  const taken = names.filter((n) => ctx.names.has(n.toLowerCase()))
  if (taken.length) err(f.naming === 'pattern' ? 'dep-pattern' : 'dep-names', `Already in use: ${taken.join(', ')}`)
  // UI-02: tags for the clones, on top of the template's own (the API drops the template's "template" tag).
  const tags = String(f.tags ?? '').split(/[\s,;]+/).filter(Boolean).map((x) => x.toLowerCase())
  for (const x of tags) if (!TAG_RE.test(x)) err('dep-tags', `Tags: “${x}” is not a tag (letters, digits, _ + . -)`)
  if (new Set(tags).size !== tags.length) err('dep-tags', 'Tags: a tag repeats')
  if (tags.length) body.tags = tags
  if (f.full && f.storage) body.storage = f.storage
  if (f.pool) { if (!POOL_RE.test(f.pool)) err('dep-pool', 'Pool: not a pool name'); else body.pool = f.pool }

  if (t?.cloudinit && f.ciOn) {
    /** @type {Record<string, any>} */
    const ci = {}
    if (f.user.trim()) {
      const p = ciuserProblem(f.user.trim())
      if (p) err('dep-user', `User: ${p}`)
      ci.user = f.user.trim()
    }
    const keys = [...ctx.savedKeys.filter((k) => !k.problem && f.saved.includes(k.id)).map((k) => k.sshkey), ...pastedKeys(f.pasted)]
    for (const [i, k] of pastedKeys(f.pasted).entries()) { const p = sshKeyProblem(k); if (p) err('dep-keys', `SSH key ${i + 1}: ${p}`) }
    const uniq = [...new Set(keys)]
    if (uniq.length > MAX_SSH_KEYS) err('dep-keys', `SSH keys: at most ${MAX_SSH_KEYS}`)
    if (uniq.length) ci.sshkeys = uniq
    if (f.ipMode === 'dhcp') ci.ipconfig0 = { mode: 'dhcp' }
    else {
      ci.ipconfig0 = { mode: 'static', ip: f.ip.trim(), gw: f.gw.trim() }
      for (const m of addressErrors(ci, Number.isNaN(count) ? 1 : count)) err('dep-ip', m)
    }
    const ns = f.nameserver.trim().split(/[\s,]+/).filter(Boolean)
    if (ns.length) {
      const p = nameserversProblem(ns)
      if (p) err('dep-ns', `DNS servers: ${p}`)
      ci.nameserver = ns.join(' ')
    }
    const sd = f.searchdomain.trim().split(/[\s,]+/).filter(Boolean)
    if (sd.length) {
      const p = searchdomainsProblem(sd)
      if (p) err('dep-search', `Search domains: ${p}`)
      ci.searchdomain = sd.join(' ')
    }
    body.cloudinit = ci
  }
  if (String(f.cores).trim()) { const c = int(f.cores); if (!(c >= 1 && c <= 128)) err('dep-cores', 'Cores: 1 to 128'); else body.cores = c }
  if (String(f.memory).trim()) { const m = int(f.memory); if (!(m >= 16)) err('dep-memory', 'Memory: 16 MiB or more'); else body.memory = m }
  if (String(f.growGb).trim()) {
    const g = int(f.growGb)
    if (!(g >= 1 && g <= 4096)) err('dep-grow', 'Grow by: 1 to 4096 GiB')
    else body.resize = { disk: f.growDisk, grow_gb: g }
  }
  if (f.haOn) body.ha = f.haRule ? { rule: f.haRule } : {}
  return { body: errors.length ? null : body, errors, names }
}
