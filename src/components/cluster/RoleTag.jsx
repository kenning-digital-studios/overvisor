// SPDX-License-Identifier: AGPL-3.0-or-later
// "Admin" or "Viewer", in the header and on a cluster's card. A role is no state, so it is never green, amber or red.
const ADMIN = 'bg-cobalt-tint text-cobalt-deep ring-cobalt/30 dark:bg-cobalt-soft/10 dark:text-cobalt-pale dark:ring-cobalt-soft/30'
const OTHER = 'bg-slate-100 text-slate-700 ring-slate-300 dark:bg-white/5 dark:text-slate-300 dark:ring-white/15'

/** @param {{ role: string|null, testid?: string }} props */
export default function RoleTag({ role, testid }) {
  if (!role) return null
  return <span data-testid={testid} className={`shrink-0 whitespace-nowrap rounded-full px-1.5 text-xs font-semibold ring-1 ring-inset ${role === 'Admin' ? ADMIN : OTHER}`}>{role}</span>
}
