// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, the tests of a last independent review: the same change a second time, in the page's own logic, and
// the state of src/lib/fwunsure.js. A number in a name is that of a finding: the test failed until that was fixed.
import { describe, expect, it } from 'vitest'
import { outcomeUnknown, planOf } from './fwforms'
import { guestKey, readSince, reading, stateOf, unsure, writing } from './fwunsure'

const NONE = { type: 'in', enable: true, action: 'ACCEPT', macro: null, proto: null, source: null, sport: null, dest: null, dport: null, iface: null, log: null, comment: null, icmp_type: null }
let digests = 0
const guest = (rules) => { const digest = `d${++digests}`; return { rules: rules.map((r, i) => ({ ...NONE, ...r, pos: i, digest })), aliases: [], ipsets: [], options: { set: [], values: {}, digest } } }
const seeded = (s) => () => { s = (s * 1103515245 + 12345) % 2147483648; return s / 2147483648 }
const moved = (rows, from, to) => { const rest = rows.filter((_, i) => i !== from); return [...rest.slice(0, to), rows[from], ...rest.slice(to)] }
const text = (rows) => rows.map((r) => r.comment).join('')
/** What the dialog would send now; null when its button is off. */
const sends = (t, d) => { const p = planOf(t, d); return p.gone || p.missing ? null : p }

describe('a change that was saved, and the same click on the rows from before', () => {
  const rnd = seeded(7)
  const list = () => Array.from({ length: 2 + Math.floor(rnd() * 5) }, () => ({ comment: 'abc'[Math.floor(rnd() * 3)] })) // many equal rules

  it('a move up or down: 20,000 random lists, no second move', () => {
    for (let n = 0; n < 20000; n++) {
      const rules = list()
      const up = rnd() < 0.5
      const pos = up ? 1 + Math.floor(rnd() * (rules.length - 1)) : Math.floor(rnd() * (rules.length - 1))
      const t = { op: 'rule_move', up, pos, seen: guest(rules) }
      const first = planOf(t, t.seen)
      const after = moved(rules, first.at.pos, first.body.to)
      expect(sends(t, guest(after)), `${text(rules)} ${pos} ${up ? 'up' : 'down'}`).toBe(null)
    }
  })

  it('a move, and somebody else adds a rule above: the rule never goes past the place that was named', () => {
    for (let n = 0; n < 5000; n++) {
      const rules = Array.from({ length: 2 + Math.floor(rnd() * 4) }, (_, i) => ({ comment: `r${i}` }))
      const pos = Math.floor(rnd() * (rules.length - 1))
      const t = { op: 'rule_move', pos, seen: guest(rules) }
      const now = [{ comment: 'new' }, ...moved(rules, pos, pos + 1)]
      const p = sends(t, guest(now))
      if (p) expect(p.body.to).toBe(pos + 1) // back to the place it was sent to, and said as "from … to …"
    }
  })

  it('a deletion: the rule that is left of two equal ones is not taken for the one that went', () => {
    for (let n = 0; n < 20000; n++) {
      const rules = list()
      const pos = Math.floor(rnd() * rules.length)
      const t = { op: 'rule_delete', pos, seen: guest(rules) }
      expect(sends(t, guest(rules.filter((_, i) => i !== pos))), `${text(rules)} ${pos}`).toBe(null)
    }
  })

  it('on or off is a state and not a turn: a second click changes nothing', () => {
    const t = { op: 'rule_toggle', pos: 0, seen: guest([{ comment: 'a' }]) }
    expect(sends(t, t.seen).body.rule.enable).toBe(false)
    expect(sends(t, guest([{ comment: 'a', enable: false }]))).toBe(null)
  })

  it('finding 2: a new rule that is rule 0 already is not offered once more: the form says why', () => {
    const t = { op: 'rule_add', seen: guest([{ comment: 'a' }]) }
    const edits = { comment: 'Once' }
    expect(sends(t, t.seen)).toBeTruthy()
    const { body } = planOf(t, t.seen, edits)
    const p = planOf(t, guest([body.rule, { comment: 'a' }]), edits)
    expect(p.missing ?? p.gone).toBeTruthy()
  })
})

describe('what was not known', () => {
  let vmid = 900
  const next = () => guestKey(++vmid)
  const read = (key, at, more = {}) => reading(key, async () => ({ at, ...more }))

  it('it ends with a read that began afterwards, and with no other', async () => {
    const key = next()
    let give
    const early = reading(key, () => new Promise((ok) => { give = ok }))
    const ended = writing(key)
    ended('X')
    const u = stateOf(key).unknown
    give({ at: 9 })
    expect(readSince(u, await early)).toBe(false) // it began before the outcome
    expect(readSince(u, await read(key, 10, { stale: true }))).toBe(false)
    expect(readSince(u, await read(key, 10))).toBe(true)
  })

  it('a failed read ends nothing and leaves nothing broken', async () => {
    const key = next()
    await read(key, 1)
    writing(key)('X')
    await expect(reading(key, () => Promise.reject(new Error('down')))).rejects.toThrow('down')
    const u = stateOf(key).unknown
    expect(unsure(u, { asked: 0, at: 1 }).page).toHaveLength(1)
    expect(unsure(u, await read(key, 2)).page).toEqual([])
  })

  it('it blocks no longer than the API gives the same copy, and a time that is missing does not block', async () => {
    const key = next()
    await read(key, 1)
    writing(key)('X')
    const u = stateOf(key).unknown
    for (let i = 0; i < 5; i++) expect(readSince(u, await read(key, 1))).toBe(false)
    expect(readSince(u, await read(key, null))).toBe(true)
    expect(readSince(u, await read(key, 0.5))).toBe(true) // a clock that was put back
  })

  it('two writes: each end counts once, and the count comes back to nothing', () => {
    const key = next()
    const [a, b] = [writing(key), writing(key)]
    expect(stateOf(key).saving).toBe(2)
    a(); a(); a('late')
    expect([stateOf(key).saving, stateOf(key).unknown]).toEqual([1, null])
    b('Y')
    expect([stateOf(key).saving, stateOf(key).unknown.title]).toEqual([0, 'Y'])
  })
})

describe('is it known?', () => {
  it('a 500 of Proxmox counts as refused in the page: the API has to say that it is not known (finding 1)', () => {
    expect(outcomeUnknown({ status: 502, code: 'pve_refused', body: { upstream_status: 500 } })).toBe(false)
    expect(outcomeUnknown({ status: 504, code: 'write_uncertain', body: { upstream_status: 500 } })).toBe(true)
  })
})
