// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2 for e2e/mock-fw02.mjs: api/app/fwnames.py in short. A guest's rules with every alias and IP set written out to its addresses, so that the mock
// asks for the guest's name for a change of an alias, an IP set or an entry as the API does. Rows as the API gives them: `errors` null or an object.
import { isIPv4, isIPv6 } from 'node:net'

const BITS = { 4: 32n, 6: 128n }
const SIDES = ['source', 'dest']
const none = () => ({ 4: [], 6: [] })

const number4 = (a) => a.split('.').reduce((n, x) => n * 256n + BigInt(x), 0n)
function number6(a) {
  const [head, tail] = new URL(`http://[${a}]`).hostname.slice(1, -1).split('::')
  const part = (x) => (x ? x.split(':') : [])
  const zeros = Array(8 - part(head).length - part(tail).length).fill('0')
  return [...part(head), ...(tail === undefined ? [] : zeros), ...part(tail)].reduce((n, x) => n * 65536n + BigInt(`0x${x}`), 0n)
}
const text4 = (n) => [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.')
const text6 = (n) => Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':')

/** An address, a network or a range: { v, from, to, zero }. null: something else, like a name. */
export function span(text) {
  const [first, last] = text.trim().split('-')
  const [a, prefix] = first.split('/')
  const v = isIPv4(a) ? 4 : isIPv6(a) ? 6 : 0
  if (!v || (last && !(isIPv4(last) || isIPv6(last)))) return null
  const number = v === 4 ? number4 : number6
  const size = 1n << (BITS[v] - BigInt(prefix ?? BITS[v]))
  const from = number(a) / size * size
  return { v, from, to: last ? number(last) : from + size - 1n, zero: prefix === '0' }
}

/** What networks match when the narrowest one that has an address decides. nets: [{ v, from, to, yes }] */
function narrowest(nets) {
  const out = none()
  for (const v of [4, 6]) {
    const mine = nets.filter((n) => n.v === v)
    const cuts = [...new Set(mine.flatMap((n) => [n.from, n.to + 1n]))].sort((x, y) => (x < y ? -1 : 1))
    cuts.slice(0, -1).forEach((from, i) => {
      const at = mine.filter((n) => n.from <= from && from <= n.to).sort((x, y) => (x.to - x.from < y.to - y.from ? -1 : 1))[0]
      if (at?.yes) out[v].push([from, cuts[i + 1] - 1n])
    })
  }
  return out
}
const written = (r) => [4, 6].flatMap((v) => r[v].map(([a, b]) => (v === 4 ? `${text4(a)}-${text4(b)}` : `${text6(a)}-${text6(b)}`))).join(',')

const lower = (list) => new Map(list.map(([k, x]) => [k.toLowerCase(), x]))
/** @param {{ name: string, cidr: string }[]} aliases @param {Record<string, any[]>} entries IP set → entries */
export const objects = (aliases, entries) => ({ aliases: lower(aliases.map((a) => [a.name, a.cidr])), ipsets: lower(Object.entries(entries)) })

/** What the names mean at one moment. own: the guest's objects, null in a group's rule; first: what they meant before the change, when `errors` was written. */
export function names(dc, own, first = null) {
  const find = (part) => {
    const p = part.trim().toLowerCase()
    const [, sign, scope = '', name] = /^(\+?)(?:([a-z]+)\/)?(.*)$/.exec(p)
    for (const [of, mine, scopes] of [[own, true, ['', 'guest']], [dc, false, ['', 'dc']]]) {
      const got = of && scopes.includes(scope) ? of[sign ? 'ipsets' : 'aliases'].get(name) : undefined
      if (got !== undefined) return { got, mine }
    }
    return null
  }
  const self = {
    cluster: () => names(dc, null, first?.cluster()),
    alias: (part) => { const f = find(part); return f && typeof f.got === 'string' ? span(f.got) : null },
    missing: (text) => !!text && text.split(',').some((p) => !span(p) && !find(p)),
    /** [what a source or destination surely has, what it may have]; null: a part cannot be written out */
    side(text) {
      const out = [none(), none()]
      for (const part of text.split(',')) {
        const net = span(part)
        let both
        if (!net && part.trim().startsWith('+')) {
          const f = find(part)
          if (!f) return null
          both = matched(f.got, f.mine ? self : self.cluster())
        } else {
          const n = net ?? self.alias(part)
          if (!n) return null
          both = [0, 1].map(() => ({ ...none(), [n.v]: [[n.from, n.to]] }))
        }
        out.forEach((mine, i) => [4, 6].forEach((v) => mine[v].push(...both[i][v])))
      }
      return out
    },
    first,
  }
  return self
}
/** [the addresses an IP set surely matches, those it may match] */
function matched(entries, at) {
  const sure = new Map()
  const unsure = []
  for (const e of entries) {
    let n = span(e.cidr)
    if (!n) {
      const old = (at.first ?? at).alias(e.cidr)
      if (e.errors && old && !old.zero) continue // faulty for another reason
      n = at.alias(e.cidr)
    } else if (e.errors) continue
    if (!n || (n.zero && e.errors)) continue
    const yes = e.nomatch !== true
    if (n.zero) { if (yes) unsure.push({ ...n, yes }); continue }
    const key = `${n.v} ${n.from} ${n.to}`
    sure.set(key, { ...n, seen: [...(sure.get(key)?.seen ?? []), yes] })
  }
  const known = [...sure.values()]
  return [narrowest(known.map((n) => ({ ...n, yes: n.seen.every(Boolean) }))), narrowest([...known.map((n) => ({ ...n, yes: n.seen.includes(true) })), ...unsure])]
}

const versions = (text) => { const all = text ? text.split(',').map(span) : [null]; return all.includes(null) ? [4, 6] : [...new Set(all.map((n) => n.v))] }
/** A rule with its names written out. closing: after the change, where what cannot be told counts so that the name is asked for; before it, the other way round. */
export function ruleWritten(r, at, closing) {
  const named = SIDES.filter((k) => r[k] && r[k].split(',').some((p) => !span(p)))
  if (r.type !== 'in' || r.enable === false || !named.length) return r
  const accept = r.action === 'ACCEPT'
  const out = { ...r }
  if (r.errors) {
    const stale = Object.keys(r.errors).every((k) => SIDES.includes(k) && (at.first ?? at).missing(r[k]))
    if (!stale || SIDES.some((k) => at.missing(r[k]))) return r
    out.errors = null
  }
  for (const k of named) {
    const has = at.side(r[k])?.[accept !== closing ? 1 : 0]
    if (!has) continue
    if (!has[4].length && !has[6].length) return { ...r, enable: false }
    out[k] = written(has)
  }
  const only = { icmp: [4], 'ipv6-icmp': [6] }[r.proto] ?? [4, 6]
  if (!only.some((v) => SIDES.every((k) => versions(out[k]).includes(v))) && (accept || !closing)) return { ...r, enable: false }
  return out
}
