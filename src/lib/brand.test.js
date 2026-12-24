// SPDX-License-Identifier: AGPL-3.0-or-later
// Contrast of the colours in brand.js, measured as WCAG 2.2 defines it: text 4.5:1, graphics and focus rings 3:1.
// The logo is exempt. Colours with an opacity are laid over what is behind them first.
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import colors from 'tailwindcss/colors'
import { CHART, COLORS as C } from './brand'

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
const over = (top, alpha, back) => `#${rgb(top).map((v, i) => Math.round(v * alpha + rgb(back)[i] * (1 - alpha)).toString(16).padStart(2, '0')).join('')}`
const lum = (hex) => {
  const [r, g, b] = rgb(hex).map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05) }
const W = '#ffffff'
const s = colors.slate
const darkTint = (c, a) => over(c, a, C.surface)

const TEXT = [
  ['primary text on the page and on a card, light', C.ink, [C.canvas, W, C.cobalt.tint]],
  ['primary text, dark', s[100], [C.night, C.surface, C.well, C.raised, s[600]]],
  ['secondary text, light', s[600], [C.canvas, W, s[100], C.cobalt.tint, over(C.cobalt.DEFAULT, 0.1, W)]],
  ['secondary text, dark', s[400], [C.night, C.surface, C.well, darkTint(W, 0.05), darkTint(C.cobalt.soft, 0.1)]],
  ['buttons and active tabs, both modes', W, [C.cobalt.DEFAULT, C.cobalt.deep]],
  ['links, light', C.cobalt.DEFAULT, [C.canvas, W, C.cobalt.tint]],
  ['links, dark', C.cobalt.soft, [C.night, C.surface, C.well]],
  ['on a cobalt tint, light', C.cobalt.deep, [C.cobalt.tint, over(C.cobalt.DEFAULT, 0.1, W), over(C.cobalt.DEFAULT, 0.2, W)]],
  ['on a cobalt tint, dark', C.cobalt.pale, [0.1, 0.15, 0.2, 0.25].map((a) => darkTint(C.cobalt.soft, a))],
  ['cyan text, light', C.cyan.deep, [C.canvas, W, C.cyan.tint]],
  ['cyan text, dark', C.cyan.pale, [C.surface, darkTint(C.cyan.DEFAULT, 0.1)]],
  ...['emerald', 'amber', 'rose', 'violet', 'blue'].map((h) => [`${h} badge, dark`, colors[h][300], [C.surface, darkTint(colors[h][500], 0.1)]]),
]
const GRAPHIC = [
  ['focus ring, light', C.cobalt.DEFAULT, [C.canvas, W]],
  ['focus ring, dark', C.cobalt.soft, [C.night, C.surface]],
  ['Live dot, light', C.cyan.line, [C.cyan.tint]],
  ['Live dot, dark', C.cyan.DEFAULT, [darkTint(C.cyan.DEFAULT, 0.1)]],
  ['usage bar on its track, light', over(C.cyan.deep, 0.8, s[200]), [s[200]]],
  ['usage bar on its track, dark', over(C.cyan.DEFAULT, 0.8, darkTint(W, 0.1)), [darkTint(W, 0.1)]],
  ...['a', 'b', 'c', 'd'].flatMap((k) => [[`chart line ${k}, light`, CHART.light[k], [W, C.canvas]], [`chart line ${k}, dark`, CHART.dark[k], [C.surface]]]),
]

describe('contrast', () => {
  for (const [min, pairs] of [[4.5, TEXT], [3, GRAPHIC]]) {
    it.each(pairs)(`%s: at least ${min}:1`, (name, fg, backs) => {
      for (const b of backs) expect(ratio(fg, b), `${name}: ${fg} on ${b}`).toBeGreaterThanOrEqual(min)
    })
  }
  it('measures as the brand decision did', () => {
    const r = (a, b) => Number(ratio(a, b).toFixed(1))
    expect([r(C.cobalt.DEFAULT, C.surface), r(C.cyan.DEFAULT, C.canvas), r(W, C.cobalt.DEFAULT), r(C.cobalt.soft, C.surface), r(C.cyan.deep, C.canvas)])
      .toEqual([2.8, 2.3, 5.2, 5.8, 5.1])
  })
})

describe('the rules in the source', () => {
  const files = readdirSync('src', { recursive: true }).filter((f) => f.endsWith('.jsx')).map((f) => [f, readFileSync(`src/${f}`, 'utf8')])
  it('no accent goes round the names: no sky class and no hex colour', () => {
    for (const [f, t] of files) expect(t.match(/[a-z]-sky-\d+|#[0-9a-fA-F]{6}\b/g), f).toBeNull()
  })
  it('cobalt and plain cyan are never the text colour on dark, nor plain cyan on light', () => {
    for (const [f, t] of files) {
      expect(t.match(/dark:(hover:)?text-(cobalt|cyan)(?![-\w])/g), f).toBeNull()
      expect(t.match(/(?<![\w-])text-cyan(?![-\w])/g), f).toBeNull()
    }
  })
  it('the logo files are the ones in docs/brand, and the tab icon is favicon.svg', () => {
    expect(readFileSync('public/favicon.svg', 'utf8')).toBe(readFileSync('docs/brand/favicon.svg', 'utf8'))
    for (const n of ['emblem', 'lockup-horizontal', 'lockup-stacked']) for (const v of ['', '-on-dark']) expect(existsSync(`docs/brand/${n}${v}.svg`)).toBe(true)
  })
})
