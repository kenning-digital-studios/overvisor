// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, UI half: the tests of a second independent review. A test with
// the number of a finding failed until that was fixed.
import { describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { createFirewallWriter } from '../data/pve'
import { OPTIONS, blockedBy, listDigest, optionsForm, outcomeUnknown, planOf, refusal, relocate, reservedBy, reservedNic, ruleBody, ruleForm } from './fwforms'

const lab = JSON.parse(readFileSync(new URL('../../fixtures/clu-01-synthetic/firewall-acme-lab.json', import.meta.url), 'utf8'))
const web1 = lab.vms[251]
const clone = (x) => JSON.parse(JSON.stringify(x))
const row = (over) => ({ type: 'in', action: 'ACCEPT', enable: true, macro: null, proto: 'tcp', source: null, dest: null, sport: null, dport: '443', iface: null, log: null, icmp_type: null, comment: null, digest: 'd1', ...over })
const guest = (rules, more = {}) => ({ ...clone(web1), rules, ...more })
const writer = (status, body) => createFirewallWriter({ base: '', fetch: vi.fn(async () => new Response(body, { status })) })
const thrown = (status, body) => writer(status, body).change('node1', 251, 'rule_move', { pos: 0 }, {}).then(() => { throw new Error('no error') }, (e) => e)

describe('was it saved?', () => {
  it('no answer of the API: not known', async () => {
    for (const [s, b] of [[200, ''], [200, '{"ok": true, "fi'], [200, 'null'], [200, '[]'], [200, '{"ok": 1}'], [500, 'Internal Server Error'], [502, '<html>'], [503, ''], [504, 'null'], [504, '"x"']]) expect(outcomeUnknown(await thrown(s, b)), `${s} ${b}`).toBe(true)
  })
  it('every 5xx of Proxmox that means a lost node: not known; its refusals: known', async () => {
    const at = async (s) => outcomeUnknown(await thrown(502, JSON.stringify({ error: 'pve_refused', upstream_status: s, detail: 'x' })))
    for (const s of [502, 503, 504, 596, 597, 598, 599]) expect(await at(s), s).toBe(true)
    for (const s of [400, 500, 501, 595]) expect(await at(s), s).toBe(false) // 595: no connection was made
  })
  it('N3: JSON of a proxy, with an `error` that is not one of the API\'s: not known', async () => {
    expect(outcomeUnknown(await thrown(504, JSON.stringify({ status: 504, error: 'Gateway Timeout' })))).toBe(true)
  })
})

describe('a move after the rule has moved', () => {
  it('N1, N2: "Move down" stands for the place it named when it was opened, and is done when the rule is there', () => {
    const [a, b, c] = [row({ comment: 'a' }), row({ comment: 'b' }), row({ comment: 'c' })]
    const t = { op: 'rule_move', pos: 0, seen: guest([a, b, c]) }
    expect(planOf(t, t.seen).body).toEqual({ to: 1 })
    expect(planOf(t, guest([b, a, c])).missing).not.toBeNull() // now it says 1 → 2, and the button is on
  })
})

describe('what is sent', () => {
  it('a form that nobody touched sends the rule as it is, for every kind of rule', () => {
    for (const r of [row(), row({ proto: null, dport: null, macro: 'SSH' }), row({ type: 'out', action: 'DROP', log: 'info' }), row({ type: 'group', action: 'webservers', proto: null, dport: null, iface: 'net0' }), row({ enable: false, source: '+dc/management', sport: '1:2', comment: 'x' })]) {
      const { digest: _d, icmp_type: _i, ...rest } = r
      expect(ruleBody(ruleForm(r))).toEqual(rest)
      expect(planOf({ op: 'rule_edit', pos: 0, seen: guest([r]) }, guest([r])).missing).not.toBeNull()
    }
  })
  it('options: every edit there and back sends nothing, and only touched ones are sent', () => {
    for (const { key, values } of OPTIONS) for (const v of values ?? ['on', 'off']) {
      const p = planOf({ op: 'options', seen: web1 }, web1, { [key]: v })
      const same = optionsForm(web1.options)[key] === v
      expect(Object.keys(p.body.set)).toEqual(same ? [] : [key])
      expect(p.body.unset).toEqual([])
      expect(!!p.missing).toBe(same)
    }
  })
  it('no plan ever carries a typed name', () => {
    const t = [{ op: 'options' }, { op: 'rule_add' }, { op: 'rule_delete', pos: 0 }, { op: 'alias_delete', name: 'balancer' }, { op: 'ipset_delete', name: 'ipfilter-net0' }]
    for (const x of t) expect(planOf({ ...x, seen: web1 }, web1, { confirm: 'web1' }).body).not.toHaveProperty('confirm')
  })
  it('an empty list has no digest, and says so with null', () => expect(listDigest([])).toBeNull())
})

it('relocate, 5,000 random lists: a rule it names is equal to the old one, or everything else stayed', () => {
  let n = 7
  const rnd = (k) => { n = (n * 1103515245 + 12345) % 2147483648; return n % k }
  for (let i = 0; i < 5000; i++) {
    const was = Array.from({ length: 1 + rnd(5) }, () => row({ dport: String(rnd(3)) }))
    const pos = rnd(was.length)
    const now = [...was]
    for (let k = rnd(3); k >= 0; k--) { const at = rnd(now.length + 1); if (rnd(2) || !now.length) now.splice(at, 0, row({ dport: String(rnd(3)) })); else now.splice(Math.min(at, now.length - 1), 1) }
    const to = relocate(was, pos, now)
    if (to === null) continue
    const equal = now[to].dport === was[pos].dport
    expect(equal ? now.filter((r) => r.dport === was[pos].dport).length >= was.filter((r) => r.dport === was[pos].dport).length : to === pos && now.length === was.length && now.every((r, j) => j === pos || r.dport === was[j].dport)).toBe(true)
  }
})

it('reserved names, as the API reads them', () => {
  for (const n of ['ipfilter-net0', 'IPFilter-NET31', 'ipfilter-net007']) expect(reservedNic(n)).not.toBeNull()
  for (const n of ['ipfilter-net', 'xipfilter-net0', 'ipfilter-net0-old', 'ipfilter-eth0', '', undefined]) expect(reservedNic(n)).toBeNull()
  expect(reservedBy([{ name: 'ipfilter-net0', entries: [{ cidr: null }, { cidr: 'dc/spare' }] }], 'spare')).toEqual([])
})

it('the reasons why a guest is read only: each once, each with its fix when it has one', () => {
  const ok = { allowed: true, reason: null }
  expect(blockedBy({ writable: true, write_blocked: null }, ok)).toEqual([])
  for (const d of [{}, { writable: false }, { writable: null, write_blocked: null }, { writable: 'yes' }]) expect(blockedBy(d, ok), JSON.stringify(d)).toHaveLength(1) // anything but true is read only
  expect(blockedBy({ writable: true }, { allowed: false, reason: 'Needs overvisor-admins' })).toHaveLength(1)
})

it('every refusal the API can give has a reason and a fix', () => {
  for (const code of ['lockout_guard', 'invalid', 'bad_request', 'changed', 'in_use', 'not_empty', 'locked', 'moved', 'not_found', 'confirm_needed', 'confirm_mismatch', 'pve_refused', 'audit_failed', 'rate_limited', 'forbidden', 'csrf', 'unauthenticated',
    'signed_out', 'writes_not_configured', 'pve_unauthorized', 'pve_error', 'cluster_unreachable', 'write_uncertain', 'network', 'invalid_answer']) {
    for (const asked of [true, false]) {
      const no = refusal({ code, status: 409, body: { detail: 'Something', check: 'console_guest', reason: 'r', fix: 'f' }, message: 'Something' }, asked)
      expect([no.check, no.why, no.fix].every((x) => typeof x === 'string' && x.length), code).toBe(true)
    }
  }
})
