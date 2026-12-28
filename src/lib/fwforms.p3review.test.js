// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 3, independent review: whatever a dialog of the cluster's objects would send that is not what
// Proxmox has is a row of "Now" and "After", also when the form does not show the field.
import { expect, test } from 'vitest'
import { planOf, withObjects } from './fwforms'

const KEYS = ['type', 'action', 'enable', 'macro', 'proto', 'source', 'dest', 'sport', 'dport', 'iface', 'log', 'comment']
function dice(seed) { let s = seed; const r = () => { s = (s * 1103515245 + 12345) % 2147483648; return s / 2147483648 }; return { r, one: (a) => a[Math.floor(r() * a.length)] } }
const nul = (v) => v ?? null

test('random rules, aliases, IP sets and entries: every difference is shown, and nothing else is', () => {
  let differ = 0
  for (let n = 0; n < 20_000; n += 1) {
    const { r, one } = dice(n + 1)
    const maybe = (...a) => (r() < 0.45 ? one(a) : null)
    const rule = { pos: 0, digest: 'a', errors: null, type: one(['in', 'out', 'forward']), action: one(['ACCEPT', 'DROP', 'REJECT']), enable: one([true, false, null]), macro: maybe('HTTPS'), proto: maybe('tcp', 'udp', 'icmp', 'odd'),
      source: maybe('dc/partners', '10.20.0.5, 10.20.0.6'), dest: maybe('+dc/suppliers'), sport: maybe('80'), dport: maybe('443', 'https'), iface: null, icmp_type: maybe('echo-request'), log: maybe('info', 'strange'), comment: maybe('Web', ' Web ', '') }
    const alias = { name: 'shop', cidr: '10.20.0.9', comment: maybe('A', ' A '), digest: 'b' }
    const entry = { cidr: '10.20.0.9', nomatch: one([true, false, null]), comment: maybe('A', ' A '), errors: null }
    const set = { name: 'shops', comment: maybe('A', ' A '), digest: 'c', entries: [entry] }
    const g = { group: 'web', comment: maybe('A', ' A '), digest: 'd', rules: [rule] }
    const d = withObjects({ groups: [g], aliases: [alias], ipsets: [set] }, { writable: true, write_blocked: null, groups: [], aliases: [], ipsets: [{ name: 'shops', entries_digest: 'e' }] }, {})
    const edits = r() < 0.3 ? {} : { comment: one(['New', '', ' New ']), ...(r() < 0.4 ? { macro: one(['', 'SSH']) } : {}), ...(r() < 0.4 ? { proto: one(['', 'tcp', 'icmp']) } : {}) }
    const shown = (p) => p.changes.map((c) => c.key).sort()
    for (const [op, more] of [['rule_edit', edits], ['rule_toggle', {}]]) {
      const p = planOf({ op, group: 'web', pos: 0, seen: d }, d, more)
      const want = KEYS.filter((k) => nul(p.body.rule[k]) !== nul(rule[k]))
      expect(shown(p), `${n} ${op}`).toEqual(want.sort())
      differ += want.length
    }
    const only = { comment: edits.comment ?? undefined }
    if (only.comment === undefined) delete only.comment
    for (const [t, was] of [[{ op: 'alias_edit', name: 'shop' }, alias], [{ op: 'ipset_edit', name: 'shops' }, set], [{ op: 'group_edit', group: 'web' }, g], [{ op: 'entry_edit', name: 'shops', cidr: '10.20.0.9' }, entry]]) {
      const p = planOf({ ...t, seen: d }, d, only)
      expect(p.body.rename).toBeUndefined()
      const want = ['cidr', 'nomatch', 'comment'].filter((k) => k in p.body && nul(p.body[k]) !== nul(was[k]))
      expect(shown(p), `${n} ${t.op}`).toEqual(want.sort())
    }
  }
  expect(differ).toBeGreaterThan(20_000)
})
