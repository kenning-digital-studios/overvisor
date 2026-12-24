// SPDX-License-Identifier: AGPL-3.0-or-later
// Applied before first paint so there is no light/dark flash. A file, not an inline script, so the
// Content-Security-Policy can stay script-src 'self'. Choice: 'dark' (default) | 'light' | 'system'.
// Keep in step with src/lib/theme.js.
(function () {
  var choice = 'dark'
  try {
    var v = localStorage.getItem('pm:theme')
    if (v === 'dark' || v === 'light' || v === 'system') choice = v
  } catch (e) { /* storage blocked */ }
  var dark = choice === 'dark' || (choice === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light'
})()
