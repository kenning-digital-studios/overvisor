// SPDX-License-Identifier: AGPL-3.0-or-later
import { COLORS } from './src/lib/brand.js'

/** Class-based dark mode. Inter for the interface, JetBrains Mono for names, ids, metrics and the audit log; both self-hosted. */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: COLORS,
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
}
