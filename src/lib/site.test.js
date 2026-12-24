// SPDX-License-Identifier: AGPL-3.0-or-later
// GEN-01: the deployment's policy in the browser: nothing is assumed without it, and each value changes what is shown.
import { afterEach, describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { getSite as fetchSite } from '../data/pve'
import { tagTone } from '../components/ui'
import { primaryIp } from './ips'
import { buildTags, tagsAfterBuild } from './prov'
import { NO_SITE, getSite, hasTag, setSite } from './site'
import { formatClock, formatTimestamp } from './time'

const example = JSON.parse(readFileSync('deploy/examples/site.json', 'utf8'))
const answer = (body, init = {}) => async () => new Response(JSON.stringify(body), { status: 200, ...init })
afterEach(() => setSite(example))

describe('site policy', () => {
  it('without an answer: UTC, no tag means anything, no source link', () => {
    setSite(null)
    expect(getSite()).toBe(NO_SITE)
    expect(formatTimestamp(1765577160)).toBe('2025-12-12 22:06 UTC')
    for (const m of ['pinned', 'critical', 'template', 'gpu']) expect(hasTag(['pinned', 'critical', 'template', 'gpu'], m)).toBe(false)
    expect(tagTone('critical')).toBe('neutral')
  })

  it('the time zone is the site\'s and changes with it', () => {
    setSite({ ...example, timezone: 'Europe/Berlin' })
    expect(formatClock(1765577160)).toBe('23:06')
    setSite({ ...example, timezone: 'America/New_York' })
    expect(formatClock(1765577160)).toBe('17:06')
  })

  it('tag meanings and colours are the site\'s own words, any case', () => {
    setSite({ ...example, tags: { pinned: 'stay', critical: 'vip', template: 'golden', gpu: null, colors: { vip: 'blue', shop: 'green' } } })
    expect(hasTag(['Stay'], 'pinned')).toBe(true)
    expect(hasTag(['pinned'], 'pinned')).toBe(false)
    expect([tagTone('VIP'), tagTone('shop'), tagTone('prod')]).toEqual(['red', 'green', 'neutral'])
    expect(buildTags(['golden', 'x'])).toEqual(['x', 'template-build'])
    expect(tagsAfterBuild(['x', 'template-build'])).toEqual(['x', 'golden'])
  })

  it('a site without a template tag: a finished build only loses its build tag', () => {
    setSite({ ...example, tags: { ...example.tags, template: null } })
    expect(tagsAfterBuild(['x', 'template-build'])).toEqual(['x'])
  })

  it('primary address: the site\'s own skip lists', () => {
    const nic = (name, ip) => ({ name, mac: null, ipv4: [{ address: ip, prefix: 24 }], ipv6: [] })
    const agent = [nic('eth0', '10.9.0.4'), nic('ens18', '10.20.0.60')]
    const first = () => primaryIp(agent)
    const usual = first()
    setSite({ ...example, primary_ip: { skip_interfaces: ['eth*'], skip_ranges: [] } })
    expect(usual).toBe('10.9.0.4')
    expect(first()).toBe('10.20.0.60')
    setSite({ ...example, primary_ip: { skip_interfaces: [], skip_ranges: ['10.9.0.0/16'] } })
    expect(first()).toBe('10.20.0.60')
  })

  it('GET /api/v1/site: the answer, or null when it cannot be read', async () => {
    expect(await fetchSite({ fetch: answer({ name: 'x', tags: {} }) })).toEqual({ name: 'x', tags: {} })
    expect(await fetchSite({ fetch: answer({ error: 'no' }, { status: 503 }) })).toBeNull()
    expect(await fetchSite({ fetch: answer({}) })).toBeNull()
    expect(await fetchSite({ fetch: async () => { throw new TypeError('network') } })).toBeNull()
  })
})
