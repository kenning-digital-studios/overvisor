// SPDX-License-Identifier: AGPL-3.0-or-later
/* global __APP_VERSION__, __GIT_SHA__ */
// CalVer build version (YYYY.MM.DD-N), injected by vite.config.js.
export const BUILD = {
  version: typeof __APP_VERSION__ === 'string' ? __APP_VERSION__ : 'dev',
  sha: typeof __GIT_SHA__ === 'string' ? __GIT_SHA__ : 'dev',
}
