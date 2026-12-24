// SPDX-License-Identifier: AGPL-3.0-or-later
// Overvisor's colours, named once by role (docs/BRAND.md). tailwind.config.js makes classes of them (bg-cobalt,
// dark:bg-surface, …), the charts read the values, and brand.test.js measures every pair in PAIRS.
// Green, amber and red are not here: they mean healthy, warning and failed, and stay Tailwind's emerald, amber and rose.

export const COLORS = {
  ink: '#1E293B', // Deep Slate: primary text on light
  canvas: '#F8FAFC', // Alabaster: the page in light mode
  // Dark mode, from the back to the front
  night: '#020617', // the page
  well: '#0F172A', // inputs and other hollows in a card
  surface: '#1E293B', // Deep Slate: cards, header, menus, dialogs
  raised: '#334155', // neutral buttons and tooltips, on a card
  cobalt: {
    DEFAULT: '#2563EB', // the fill of buttons and active tabs in both modes; links and active text on light
    deep: '#1D4ED8', // that fill under the pointer; text on a cobalt tint, on light
    soft: '#60A5FA', // links, active text and focus rings on dark
    pale: '#93C5FD', // text on a cobalt tint, on dark
    tint: '#EFF6FF', // selected rows and information, on light
  },
  cyan: {
    DEFAULT: '#06B6D4', // live and telemetry: dots, and lines on dark
    line: '#0891B2', // chart lines on light
    deep: '#0E7490', // text on light
    pale: '#67E8F9', // text on a cyan tint, on dark
    tint: '#ECFEFF', // behind the Live badge, on light
  },
}

/** Series colours of the charts per theme: a = CPU and other live lines, b = memory, c = the third, d = received. */
export const CHART = {
  light: { grid: 'rgb(148 163 184 / 0.35)', a: COLORS.cyan.line, b: '#7c3aed', c: '#d97706', d: '#059669', fill: 0.18 },
  dark: { grid: 'rgb(148 163 184 / 0.14)', a: COLORS.cyan.DEFAULT, b: '#a78bfa', c: '#fbbf24', d: '#34d399', fill: 0.22 },
}
