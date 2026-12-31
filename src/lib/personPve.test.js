// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { createOpsClient } from '../data/ops'
import { createPveAdapter } from '../data/pve'
import { accountOf, signinAddress } from './personPve'

const EXAMPLE = JSON.parse(readFileSync(new URL('../../api/tests/personpve.example.json', import.meta.url)))
const AT = EXAMPLE.off.fetched_at
const GOT = 5_000_000 // this browser's clock is far off
const see = (name, later = 0, more = {}) => accountOf({ data: { ...EXAMPLE[name].data, ...more }, at: AT, got: GOT }, GOT + later * 1000)

describe('what the card shows', () => {
  it('nothing when it is off or the API is older', () => {
    expect(see('off')).toBeNull()
    expect(accountOf(null, 0)).toBeNull()
    expect(accountOf(undefined, 0)).toBeNull()
  })
  it('not signed in, and Proxmox\'s refusal', () => {
    expect(see('not_signed_in')).toMatchObject({ signedIn: false, problem: null, rights: null, ends: null })
    expect(see('problem_sign_in')).toMatchObject({ signedIn: false, problem: EXAMPLE.problem_sign_in.data.problem })
  })
  it('signed in: who, until when and every area', () => {
    const { until, rights } = EXAMPLE.signed_in_some.data
    const a = see('signed_in_some')
    expect(a).toMatchObject({ signedIn: true, as: 'admin@acme.example@entra', until, ends: GOT + (until - AT) * 1000 })
    expect(a.rights.map((r) => [r.area, r.path, r.missing])).toEqual(rights.map((r) => [r.area, r.path, r.missing]))
    expect(a.rights.map((r) => r.status.label)).toEqual(rights.map((r) => ({ all: 'Full', some: 'Partly', none: 'None' })[r.state]))
    expect(see('signed_in_all').rights.every((r) => r.status.tone === 'good')).toBe(true)
    expect(see('problem_rights')).toMatchObject({ signedIn: true, rights: null, problem: EXAMPLE.problem_rights.data.problem })
  })
  it('the end counts by the API\'s clock, and takes the rights with it', () => {
    const left = EXAMPLE.signed_in_all.data.until - AT
    expect(see('signed_in_all', left - 1).signedIn).toBe(true)
    expect(see('signed_in_all', left)).toMatchObject({ signedIn: false, rights: null, ends: null })
  })
  it('values it does not know are not said to be fine', () => {
    const [a, b] = see('signed_in_all', 0, { as: 'a\u202Eb\nc', until: 'x', rights: [{ area: 'Guests', path: '/vms', state: 'constructor', missing: 'x' }, null] }).rights
    expect(a).toEqual({ area: 'Guests', path: '/vms', status: { tone: 'unknown', label: 'Unknown' }, missing: [] })
    expect(b).toMatchObject({ area: '—', status: { label: 'Unknown' } })
    expect(see('signed_in_all', 0, { as: 'a\u202Eb\nc', until: 'x' })).toMatchObject({ as: 'ab c', until: null, ends: null })
  })
})

it('only a plain https address is opened', () => {
  expect(signinAddress(EXAMPLE.begin.go)).toBe(EXAMPLE.begin.go)
  for (const go of ['http://login.acme.example/', 'javascript:alert(1)', 'data:text/html,x', '//login.acme.example/', '/c/acme-lab', 'https://a@login.acme.example/', 'https://:b@login.acme.example/', '', null, undefined, {}, [EXAMPLE.begin.go]]) {
    expect(() => signinAddress(go), String(go)).toThrow('not a plain https address')
  }
})

describe('the routes', () => {
  const answer = (status, body, headers = {}) => async () => new Response(JSON.stringify(body), { status, headers })
  const read = (fetch) => createPveAdapter({ base: '', fetch }).getPveSignin()
  it('reads with the API\'s clock, else with the time of the answer', async () => {
    expect(await read(answer(200, EXAMPLE.not_signed_in))).toMatchObject({ data: EXAMPLE.not_signed_in.data, at: AT })
    expect(await read(answer(200, EXAMPLE.not_signed_in, { date: 'Thu, 31 Dec 2026 12:00:00 GMT' }))).toMatchObject({ at: Date.UTC(2026, 11, 31, 12) / 1000 })
  })
  it('an API without the route is no error; every other failure is one', async () => {
    expect(await read(answer(404, { detail: 'Not Found' }))).toBeNull()
    await expect(read(answer(500, { error: 'internal' }))).rejects.toMatchObject({ kind: 'upstream' })
    await expect(read(answer(401, {}))).rejects.toMatchObject({ kind: 'signed_out' })
    for (const data of [[], null, {}, { mode: 'on' }, { mode: 'maybe', signed_in: true }]) await expect(read(answer(200, { data }))).rejects.toMatchObject({ kind: 'invalid' })
  })
  it('begins and ends with the header of every write', async () => {
    const sent = []
    const ops = createOpsClient({ base: '', fetch: async (path, o) => { sent.push([o.method, path, o.headers['X-Overvisor-Intent'], o.body]); return new Response('{}') } })
    await ops.pveSignIn('/c/acme-lab')
    await ops.pveSignOut()
    expect(sent).toEqual([['POST', '/pve-signin', '1', '{"back":"/c/acme-lab"}'], ['DELETE', '/pve-signin', '1', undefined]])
  })
})
