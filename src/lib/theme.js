// SPDX-License-Identifier: AGPL-3.0-or-later
// Theme choice: 'dark' (default), 'light' or 'system'. Stored in localStorage under pm:theme; the
// same key and default are read by public/theme-init.js before first paint.
import { useEffect, useSyncExternalStore } from 'react'

export const THEME_KEY = 'pm:theme'
export const THEME_DEFAULT = 'dark'
export const THEME_CHOICES = ['dark', 'light', 'system']

const listeners = new Set()
let memoryChoice = THEME_DEFAULT

export function getThemeChoice() {
  try {
    const v = localStorage.getItem(THEME_KEY)
    return THEME_CHOICES.includes(v) ? v : THEME_DEFAULT
  } catch {
    return memoryChoice
  }
}

export function setThemeChoice(choice) {
  if (!THEME_CHOICES.includes(choice)) return
  memoryChoice = choice
  try { localStorage.setItem(THEME_KEY, choice) } catch { /* storage blocked: keep it for this page */ }
  applyTheme(choice)
  listeners.forEach((l) => l())
}

const systemDark = () => window.matchMedia('(prefers-color-scheme: dark)').matches

export function applyTheme(choice) {
  const dark = choice === 'dark' || (choice === 'system' && systemDark())
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light'
}

function subscribeChoice(l) {
  listeners.add(l)
  return () => listeners.delete(l)
}

/** The stored choice, kept in sync across components. Follows the OS while the choice is 'system'. */
export function useThemeChoice() {
  const choice = useSyncExternalStore(subscribeChoice, getThemeChoice)
  useEffect(() => {
    applyTheme(choice)
    if (choice !== 'system') return undefined
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    const on = () => applyTheme('system')
    mq.addEventListener('change', on)
    return () => mq.removeEventListener('change', on)
  }, [choice])
  return [choice, setThemeChoice]
}

function subscribeDark(l) {
  const mo = new MutationObserver(l)
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
  return () => mo.disconnect()
}
const isDark = () => document.documentElement.classList.contains('dark')

/** True while the page is rendered dark (for things CSS classes cannot reach, such as chart strokes). */
export const useIsDark = () => useSyncExternalStore(subscribeDark, isDark)
