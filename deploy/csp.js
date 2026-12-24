// SPDX-License-Identifier: AGPL-3.0-or-later
// Content-Security-Policy for the built app, in one place: vite.config.js puts it in the page's <meta>, and
// deploy/nginx-container.conf sends the same string as a header (src/lib/deploy.test.js checks they match).
// Everything is self-hosted: no CDN, no font host, no telemetry, and connect-src 'self' means the bundle cannot
// reach any other host even by mistake.
export const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ')
