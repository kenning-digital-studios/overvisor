// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
// TIER-01: failover priority tiers. A Proxmox tag tier-0 … tier-3 on a guest; tierguard (on the PVE nodes), when it runs
// with --enforce, holds what does not fit after a node failure. In dry run, its default, it only logs (BKP-01).
// An HA guest with no tier tag is tier 1, shown as "untagged". The same rule as
// api/app/balance.py tier_of and tierguard/tierguard.py parse_tier (src/lib/tiers.test.js checks the cases).
import { splitTags } from './format'

export const TIERS = [0, 1, 2, 3]
export const DEFAULT_TIER = 1
const TIER_RE = /^tier-(\d+)$/

/** BKP-01: what every text about tiers must say. Proxmox's API does not show the mode tierguard runs in, so the text is true in both. */
export const TIER_MODE_NOTE = 'tierguard acts on tiers only when it runs with --enforce. In dry run, its default, it only logs what it would do, and HA restarts every guest.'

/** What each tier means after a node failure: true with tierguard enforcing, in dry run and without it. */
export const TIER_TEXT = {
  0: 'always restarted, never held',
  1: 'restarted, unless tierguard enforces and there is no room',
  2: 'restarted, unless tierguard enforces and there is no room after tier 1',
  3: 'restarted, unless tierguard enforces and holds it',
}

/** @param {string} tag */
export const isTierTag = (tag) => TIER_RE.test(String(tag).trim().toLowerCase())

/**
 * Tags (Proxmox string or list) → { tier, tagged }. Several tier tags: the lowest number; tier-N outside 0–3 is not a tier.
 * @param {string | string[] | null | undefined} tags
 */
export function tierOf(tags) {
  const list = Array.isArray(tags) ? tags : splitTags(tags)
  const found = list.map((t) => TIER_RE.exec(String(t).trim().toLowerCase())).filter(Boolean)
    .map((m) => Number(/** @type {RegExpExecArray} */ (m)[1])).filter((n) => TIERS.includes(n)).sort((a, b) => a - b)
  return found.length ? { tier: found[0], tagged: true } : { tier: DEFAULT_TIER, tagged: false }
}

/**
 * The tags with exactly one tier tag (or none when tier is null), the others kept in order.
 * @param {string[]} tags @param {number | null} tier
 */
export function withTier(tags, tier) {
  const rest = tags.filter((t) => !isTierTag(t))
  return tier == null ? rest : [...rest, `tier-${tier}`]
}

/** "Tier 1 (untagged)" / "Tier 2". @param {{tier:number, tagged:boolean}} t */
export const tierLabel = (t) => `Tier ${t.tier}${t.tagged ? '' : ' (untagged)'}`
