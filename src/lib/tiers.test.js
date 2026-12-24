// SPDX-License-Identifier: AGPL-3.0-or-later
// TIER-01: the tier rule (same cases as api/tests/test_tier01.py and tierguard's tests) and the Options form's tier field.
import { describe, expect, it } from 'vitest'
import { optionsDiff, optionsFrom } from '../components/VmSettings'
import { TIER_MODE_NOTE, TIER_TEXT, isTierTag, tierLabel, tierOf, withTier } from './tiers'

describe('tierOf', () => {
  it.each([
    ['', 1, false], ['prod', 1, false], ['tier-0', 0, true], ['tier-3;prod', 3, true], ['tier-2 tier-1', 1, true],
    ['tier-7', 1, false], ['TIER-2', 2, true], ['tier-12;tier-2', 2, true], ['xtier-1', 1, false], ['tier-01', 1, true],
  ])('%s → tier %i', (tags, tier, tagged) => {
    expect(tierOf(tags)).toEqual({ tier, tagged })
  })
  it('takes a list too, and labels', () => {
    expect(tierOf(['prod', 'tier-2'])).toEqual({ tier: 2, tagged: true })
    expect(tierLabel({ tier: 1, tagged: false })).toBe('Tier 1 (untagged)')
    expect(tierLabel({ tier: 0, tagged: true })).toBe('Tier 0')
  })
})

describe('withTier', () => {
  it('keeps one tier tag, the others in order', () => {
    expect(withTier(['prod', 'tier-1', 'app', 'tier-3'], 2)).toEqual(['prod', 'app', 'tier-2'])
    expect(withTier(['prod', 'tier-1'], null)).toEqual(['prod'])
    expect(isTierTag('Tier-2')).toBe(true)
    expect(isTierTag('tier-2x')).toBe(false)
  })
})

describe('Options: failover tier', () => {
  const cfg = { name: 'build1', tags: 'prod;tier-3;ubuntu', digest: 'a'.repeat(40) }
  it('reads the tier into its own field and keeps it out of the tags field', () => {
    const was = optionsFrom(cfg)
    expect(was.tags).toBe('prod ubuntu')
    expect(was.tier).toBe('3')
    expect(optionsDiff(was, was)).toEqual({ body: {}, errors: [] })
  })
  it('changing the tier writes exactly one tier tag', () => {
    const was = optionsFrom(cfg)
    expect(optionsDiff(was, { ...was, tier: '1' }).body).toEqual({ tags: ['prod', 'ubuntu', 'tier-1'] })
    expect(optionsDiff(was, { ...was, tier: '' }).body).toEqual({ tags: ['prod', 'ubuntu'] })
    expect(optionsDiff(was, { ...was, tags: 'prod ubuntu web' }).body).toEqual({ tags: ['prod', 'ubuntu', 'web', 'tier-3'] })
  })
  it('an untagged guest gets one', () => {
    const was = optionsFrom({ name: 'x', tags: 'prod' })
    expect(was.tier).toBe('')
    expect(optionsDiff(was, { ...was, tier: '0' }).body).toEqual({ tags: ['prod', 'tier-0'] })
  })
  it('a tier typed as a tag is refused (the field sets it)', () => {
    const was = optionsFrom(cfg)
    const { errors } = optionsDiff(was, { ...was, tags: 'prod ubuntu tier-2' })
    expect(errors).toContain('Tags: set the failover tier with the Failover tier field, not as a tag')
  })
})

// BKP-01: tierguard's default is dry run, in which HA restarts every guest. The console cannot see the mode.
describe('texts are true whether tierguard enforces or not', () => {
  it('no tier is promised to stay off, or to wait for room, without the condition', () => {
    for (const t of [1, 2, 3]) expect(TIER_TEXT[t]).toMatch(/^restarted, unless tierguard enforces and /)
    expect(TIER_TEXT[0]).toBe('always restarted, never held')
    expect(TIER_MODE_NOTE).toContain('--enforce')
    expect(TIER_MODE_NOTE).toContain('In dry run, its default, it only logs')
  })
})
