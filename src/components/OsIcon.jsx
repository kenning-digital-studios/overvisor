// SPDX-License-Identifier: AGPL-3.0-or-later
// Small OS glyphs drawn inline (no icon font, no CDN). Simplified shapes, not the vendors' logos.
import { OS_LABEL } from '../lib/guests'

const GLYPHS = {
  windows: (
    <g fill="currentColor">
      <rect x="3" y="3" width="8.2" height="8.2" rx="0.8" />
      <rect x="12.8" y="3" width="8.2" height="8.2" rx="0.8" />
      <rect x="3" y="12.8" width="8.2" height="8.2" rx="0.8" />
      <rect x="12.8" y="12.8" width="8.2" height="8.2" rx="0.8" />
    </g>
  ),
  ubuntu: (
    <g>
      <circle cx="12" cy="12" r="10.5" fill="currentColor" />
      <circle cx="12" cy="12" r="4.4" fill="none" stroke="white" strokeWidth="1.7" />
      <circle cx="18.2" cy="12" r="1.75" fill="white" />
      <circle cx="8.9" cy="17.37" r="1.75" fill="white" />
      <circle cx="8.9" cy="6.63" r="1.75" fill="white" />
    </g>
  ),
  debian: (
    <path fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"
      d="M16.8 16.2A7 7 0 1 1 18.6 9.4M15.2 12.6a3.2 3.2 0 1 1-1.2-3.4" />
  ),
  other: (
    <g fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round">
      <rect x="3.5" y="4" width="17" height="6.5" rx="1.5" />
      <rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5" />
      <path d="M7 7.25h.01M7 16.75h.01" strokeWidth="2.6" strokeLinecap="round" />
    </g>
  ),
}

const TONE = {
  windows: 'text-cobalt dark:text-cobalt-soft',
  ubuntu: 'text-orange-600 dark:text-orange-500',
  debian: 'text-rose-600 dark:text-rose-400',
  other: 'text-slate-500 dark:text-slate-400',
}

export default function OsIcon({ os, className = 'h-4 w-4' }) {
  const key = os && GLYPHS[os] ? os : 'other'
  const label = OS_LABEL[os] ?? 'OS not identified from tags'
  return (
    <svg viewBox="0 0 24 24" role="img" aria-label={label} data-os={key} className={`${className} shrink-0 ${TONE[key]}`}>
      <title>{label}</title>
      {GLYPHS[key]}
    </svg>
  )
}
