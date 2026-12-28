// SPDX-License-Identifier: AGPL-3.0-or-later
import { execSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { CSP } from './deploy/csp.js'
import { collect as apiCallFamilies } from './scripts/api-calls.mjs'

// CalVer build version for the footer: YYYY.MM.DD-N, the date in the time zone APP_TZ (default UTC).
// APP_VERSION from the environment wins when it is well formed (scripts/build-env.sh passes it to the Docker build,
// which has no .git in its context);
// otherwise it is derived from git: the date of the newest commit that changes the app, N = how
// many such commits on that date. Commits that only touch docs/ (reports, screenshots) are not
// app changes and do not bump the version, so screenshots committed after the code show its version.
// Deterministic per commit, no network, works offline.
const CALVER_RE = /^\d{4}\.\d{2}\.\d{2}-[1-9]\d*$/
const REF_RE = /^[0-9a-f]{40}$/

const TZ = process.env.APP_TZ || 'UTC'

function buildDate(iso) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(new Date(iso))
  const get = (t) => parts.find((p) => p.type === t).value
  return `${get('year')}.${get('month')}.${get('day')}`
}

function buildInfo() {
  // GIT_REF: the full commit the build is from. From the environment when well formed (Docker build), else HEAD.
  let ref = process.env.GIT_REF && REF_RE.test(process.env.GIT_REF) ? process.env.GIT_REF : ''
  let version = process.env.APP_VERSION && CALVER_RE.test(process.env.APP_VERSION) ? process.env.APP_VERSION : null
  try {
    const git = (cmd) => execSync(cmd, { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim()
    if (!ref) ref = git('git rev-parse HEAD')
    const appLog = (fmt) => git(`git log --format=${fmt} -n 200 HEAD -- . ":(exclude)docs"`).split('\n')
    if (!version) {
      const dates = appLog('%cI')
      const day = buildDate(dates[0])
      const n = dates.filter((d) => buildDate(d) === day).length
      version = `${day}-${n}`
    }
  } catch {
    // Not a git checkout: fall back to today's date, build 1.
  }
  return { version: version || `${buildDate(new Date().toISOString())}-1`, ref, sha: ref ? ref.slice(0, 7) : 'dev' }
}

const build = buildInfo()

// The Content-Security-Policy (deploy/csp.js) is for the built app only: the dev server needs inline scripts for hot reload.

// GET /healthz in the container (deploy/nginx-container.conf) serves this file: written at build time, no runtime code.
const healthz = {
  name: 'overvisor-healthz',
  apply: 'build',
  generateBundle() {
    this.emitFile({ type: 'asset', fileName: 'healthz.json', source: `${JSON.stringify({ ok: true, version: build.version, ref: build.ref })}\n` })
  },
}

// DEPLOY-01: the API path families this bundle calls (scripts/api-calls.mjs). scripts/smoke.sh checks them against the
// running API's route table (`python -m app.routecheck`), so a UI that calls a route the API lacks fails the deploy.
const apiCalls = {
  name: 'overvisor-api-calls',
  apply: 'build',
  generateBundle() {
    this.emitFile({ type: 'asset', fileName: 'api-calls.json', source: `${JSON.stringify({ ref: build.ref, calls: apiCallFamilies() })}\n` })
  },
}

// Keeps Vite's 500 kB chunk warning for code: any chunk other than the fixture capture over 500 kB fails the build.
const codeChunkLimit = {
  name: 'overvisor-code-chunk-limit',
  apply: 'build',
  generateBundle(_, bundle) {
    for (const c of Object.values(bundle)) {
      if (c.type === 'chunk' && !c.name.startsWith('capture-1700') && c.code.length > 500 * 1024) {
        this.error(`chunk ${c.fileName} is ${Math.round(c.code.length / 1024)} kB; code chunks must stay under 500 kB`)
      }
    }
  },
}

const cspPlugin = {
  name: 'overvisor-csp',
  apply: 'build',
  transformIndexHtml: (html) => html.replace('<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
}

// The 17:00 pressure capture carries per-disk and per-NIC counters, QEMU feature flags and CPU flag strings the
// console never reads. Drop just those at build time so the bundle does not ship them; every metric the UI
// uses (status, ballooninfo, pressure, RRD series, node memory/swap/load) is kept exactly as captured.
const CAPTURE_RE = /fixtures\/acme-lab\/metrics\.json$/
const slimCapture = {
  name: 'overvisor-slim-capture',
  enforce: 'pre',
  load(id) {
    if (!CAPTURE_RE.test(id.split('?')[0])) return null
    const c = JSON.parse(readFileSync(id.split('?')[0], 'utf8'))
    for (const g of Object.values(c.guests ?? {})) {
      for (const k of ['blockstat', 'nics', 'proxmox-support']) delete g.status?.[k]
    }
    for (const n of Object.values(c.nodes ?? {})) {
      if (n.status?.cpuinfo) delete n.status.cpuinfo.flags
    }
    return JSON.stringify(c)
  },
}

export default defineConfig({
  plugins: [slimCapture, react(), cspPlugin, codeChunkLimit, healthz, apiCalls],
  define: {
    __APP_VERSION__: JSON.stringify(build.version),
    __GIT_SHA__: JSON.stringify(build.sha),
  },
  build: {
    // 500 kB still applies to every code chunk, checked by codeChunkLimit below. The limit is raised only so
    // the bundled 17:00 fixture capture (about 690 kB of RRD numbers, lazy-loaded data, not code) builds
    // without a warning. A live adapter does not bundle it.
    chunkSizeWarningLimit: 750,
    rollupOptions: {
      output: {
        // Keep each chunk under Vite's 500 kB warning: charts and React load as their own files.
        manualChunks: (id) => (id.includes('node_modules/recharts') || id.includes('node_modules/d3-') || id.includes('node_modules/victory') ? 'charts'
          : id.includes('node_modules/react') || id.includes('node_modules/scheduler') ? 'react'
            : CAPTURE_RE.test(id.split('?')[0]) ? 'capture-1700' : id.includes('/fixtures/clu-01-synthetic/firewall-') ? 'fixtures-firewall' : id.includes('/fixtures/') ? 'fixtures' : undefined),
      },
    },
  },
  test: {
    include: ['src/**/*.test.js'],
    environment: 'node',
    setupFiles: ['src/test-setup.js'],
  },
})
