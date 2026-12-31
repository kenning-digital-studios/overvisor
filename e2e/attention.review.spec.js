// SPDX-License-Identifier: AGPL-3.0-or-later
// "Needs attention", attacked: the page with answers as the API gives them, not as the mock does.
import { readFileSync } from 'node:fs'
import { expect, test } from './helpers'
import { filterRows } from '../src/lib/storage'

test.use({ baseURL: `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })
const SOURCES = ['cluster', 'alerts', 'storage', 'backups', 'updates', 'jobs']
const EXAMPLE = JSON.parse(readFileSync(new URL('../api/tests/attention.example.json', import.meta.url), 'utf8'))
const row = (cluster, text, to) => ({ cluster, kind: 'alert', level: 'act', text, where: { type: 'cluster', name: cluster, vmid: null, count: 1 }, since: null, to })

async function open(page, items, { more = 0, wait = 0 } = {}) {
  await page.goto('/__mock/session?role=admin')
  await page.goto('/__mock/clusters?set=two')
  await page.goto('/__mock/attention?case=none') // the cards have no trouble
  await page.route('**/api/v1/attention', async (route) => {
    const at = Math.floor(Date.now() / 1000)
    const ids = [...new Set(['acme-lab', 'lab2', ...items.map((i) => i.cluster)])]
    if (wait) await new Promise((r) => { setTimeout(r, wait) })
    await route.fulfill({ json: { data: { items, more, checked: ids.flatMap((cluster) => SOURCES.map((source) => ({ cluster, source, state: 'ok', at, why: null }))) }, fetched_at: at, stale: false } })
  })
  await page.goto('/clusters')
}

test('a problem of a cluster that has no card yet is not "nothing"', async ({ page }) => {
  await open(page, [row('lab9', 'No quorum', '/c/lab9')])
  await expect(page.getByTestId('attention-none')).toHaveAttribute('data-fine', 'false', { timeout: 3000 })
})

test('the row of the late backups, as the API links it, opens the late guests', async ({ page }) => {
  await open(page, EXAMPLE.data.items.filter((i) => i.kind === 'backup').slice(0, 1))
  await page.getByTestId('attention-row').getByRole('link').click()
  await expect(page.getByTestId('backups-guest').first()).toBeVisible()
  await expect(page.getByTestId('guests-show')).toBeVisible({ timeout: 2000 })
})

test('the link of a full storage shows that storage only', () => {
  const of = (name) => ({ name, type: 'zfspool', typeLabel: 'ZFS', location: 'node1', scope: 'local', status: 'ok', content: [], nodes: ['node1'] })
  expect(filterRows([of('local'), of('local-zfs'), of('tank')], { name: 'local', node: 'node1' }).map((r) => r.name)).toEqual(['local'])
})

test('the cards that are known already do not wait for the list', async ({ page }) => {
  await open(page, [], { wait: 4000 })
  await expect(page.getByTestId('cluster-card').first()).toBeVisible()
  await page.locator('[data-testid=cluster-card][data-cluster=lab2]').getByRole('link').click()
  await expect(page.getByTestId('cluster-card')).toHaveCount(0)
  const began = Date.now()
  await page.goBack()
  await expect(page.getByTestId('cluster-card').first()).toBeVisible()
  const ms = Date.now() - began
  console.log(`cards held for ${ms} ms`)
  expect(ms).toBeLessThan(1500)
})

test('201 problems: 200 rows, and the number of all', async ({ page }) => {
  await open(page, Array.from({ length: 200 }, (_, i) => row('acme-lab', `Alert ${i}`, '/c/acme-lab')), { more: 1 })
  await expect(page.getByTestId('attention-checked')).toContainText('200 of 201 listed')
})

test('the link of a job that failed hours ago opens it, and it stays', async ({ page }) => {
  const id = '0123456789abcdef', created = Math.floor(Date.now() / 1000) - 5 * 3600
  const step = { key: 'import', label: 'Import as VM 100', status: 'failed', upid: null, node: 'node1', detail: 'no space left', started: created, ended: created + 30 }
  await page.route(`**/api/v1/clusters/acme-lab/jobs/${id}`, (r) => r.fulfill({ json: { data: { id, kind: 'import', title: 'Import 2 VMs from esx-lab', user: 'admin@acme.example', node: 'node1',
    created, ended: created + 30, status: 'failed', chains: [{ vmid: 100, name: 'shop1', node: 'node1', status: 'failed', steps: [step] }], source: {} }, fetched_at: created, stale: false } }))
  await open(page, [{ ...row('acme-lab', 'Failed: Import 2 VMs from esx-lab', `/c/acme-lab/jobs/${id}`), kind: 'job', level: 'watch' }])
  await page.getByRole('link', { name: /Failed: Import 2 VMs/ }).click()
  await expect(page.getByText('Import as VM 100')).toBeVisible()
  await page.waitForTimeout(12_000) // the store has dropped it by then: it keeps the jobs of the last hour
  await expect(page.getByText('Import as VM 100')).toBeVisible()
})
