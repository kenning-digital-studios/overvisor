// SPDX-License-Identifier: AGPL-3.0-or-later
// LIVE-01: a VITE_ADAPTER=pve build carries no fixture data. Builds the app for real into a temporary directory.
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'vite'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { collect } from '../../scripts/api-calls.mjs'
import { FORBIDDEN, FORBIDDEN_PATTERNS, checkBundle } from '../../scripts/check-bundle.mjs'

const root = fileURLToPath(new URL('../..', import.meta.url))
const out = mkdtempSync(join(tmpdir(), 'pm-bundle-'))

async function buildWith(adapter, dir) {
  const before = process.env.VITE_ADAPTER
  process.env.VITE_ADAPTER = adapter
  try {
    await build({ root, configFile: join(root, 'vite.config.js'), logLevel: 'silent', build: { outDir: dir, emptyOutDir: true } })
  } finally {
    if (before === undefined) delete process.env.VITE_ADAPTER
    else process.env.VITE_ADAPTER = before
  }
}

describe('VITE_ADAPTER=pve build', () => {
  beforeAll(async () => {
    await buildWith('pve', join(out, 'pve'))
    await buildWith('fixtures', join(out, 'fixtures'))
  }, 120_000)
  afterAll(() => rmSync(out, { recursive: true, force: true }))

  it('has no capture chunk, no JSON and none of the capture-only strings', () => {
    expect(checkBundle(join(out, 'pve'))).toEqual([])
    const assets = readdirSync(join(out, 'pve', 'assets'))
    expect(assets.some((a) => a.startsWith('pve-'))).toBe(true)
    expect(assets.filter((a) => /capture|fixture/.test(a))).toEqual([])
  })

  it('DEPLOY-01: carries api-calls.json, the API path families its own code calls', () => {
    const doc = JSON.parse(readFileSync(join(out, 'pve', 'api-calls.json'), 'utf8'))
    expect(doc.calls).toEqual(collect(undefined, (p) => readFileSync(join(root, p), 'utf8')))
    expect(doc.calls).toContain('/vms/{}/{}/console/ws')
    expect(doc.calls).toContain('/nodes/{}/storage/{}/upload')
    // every family's literal parts are in the built code: the list describes this bundle
    const js = readdirSync(join(out, 'pve', 'assets')).filter((a) => a.endsWith('.js'))
      .map((a) => readFileSync(join(out, 'pve', 'assets', a), 'utf8')).join('\n')
    const missing = doc.calls.filter((c) => c.split('{}').filter((piece) => piece.length > 1).some((piece) => !js.includes(piece)))
    expect(missing).toEqual([])
  })

  it('the check really detects fixture data (the default build has it)', () => {
    const problems = checkBundle(join(out, 'fixtures'))
    expect(problems.some((p) => p.includes('capture-1700'))).toBe(true)
    expect(FORBIDDEN.filter((s) => problems.some((p) => p.includes(`"${s}"`))).length).toBeGreaterThanOrEqual(3)
  })
})

// VM-01: the key `cipassword` may be in the app (the Cloud-Init form sends it); a password value
// after it may not.
describe('cipassword value pattern', () => {
  const flagged = (text) => FORBIDDEN_PATTERNS.some((re) => re.test(text))
  it.each(['"cipassword":"**********"', 'cipassword:"x"', "cipassword: 'secret'"])('flags %s', (text) => {
    expect(flagged(text)).toBe(true)
  })
  it.each(['cipassword:e', '"cipassword"', 'cipassword:""', 'cipassword=n'])('does not flag %s', (text) => {
    expect(flagged(text)).toBe(false)
  })
})
