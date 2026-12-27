// SPDX-License-Identifier: AGPL-3.0-or-later
// N1-01: the Balance panel shows Proxmox's balance state under its current CRS settings (§D), and the monitoring's failover
// alerts reach the user as one line each where alerts are shown (B). The pve build against the mock API; the states
// are the API's own output (fixtures/clu-01-synthetic/balance-states-acme-lab.json), swapped in with
// /__mock/balance?state=. SCREENSHOTS=1 also writes docs/screenshots/n101-*.png (light and dark).
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1920, height: 1080 } })

async function signIn(page, state) {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await page.goto('/__mock/clusters?set=two')
  if (state) await page.goto(`/__mock/balance?state=${state}`)
}

const GONE = /score|σ|How is this worked out|Nothing here moves a guest|N\+1|db1|suggest|Imbalanced|of 100/i

async function panelOf(page) {
  await page.goto('/c/acme-lab')
  const b = page.getByTestId('balance-panel')
  await expect(b).toBeVisible()
  return b
}

test('Balanced: the state, the settings in force with the Balancing settings button, the imbalance and the nodes; nothing else', async ({ page }) => {
  await signIn(page)
  const b = await panelOf(page)
  await expect(b).toHaveAttribute('data-state', 'Balanced')
  await expect(b.getByTestId('balance-state')).toHaveText('Balance · Balanced')
  await expect(b.getByTestId('balance-detail')).toHaveText('6.0 % · at or below 15 %')
  await expect(b.getByTestId('balance-settings-line')).toHaveText('Auto-rebalance on · dynamic · threshold 15 % · margin 10 % · hold 30 rounds (5 min)')
  await expect(b.getByTestId('balance-settings-open')).toHaveText('Balancing settings')
  await expect(b.getByTestId('balance-imbalance')).toHaveText('Imbalance now: 6.0 % · threshold 15 %')
  const rows = b.getByTestId('balance-nodes').locator('tbody tr')
  await expect(rows).toHaveCount(5)
  await expect(b.getByTestId('balance-nodes').locator('thead')).toHaveText(/Node\s*Memory used\s*CPU \(1 h avg\)\s*Guests/)
  await expect(b.getByTestId('balance-blockers')).toHaveCount(0)
  await expect(b.getByTestId('balance-last-move')).toHaveCount(0)  // the ops token cannot read syslog (Sys.Syslog)
  await expect(b).not.toContainText(GONE)
  await expect(b.getByRole('button')).toHaveCount(1)  // only Balancing settings: no explanation toggle, no migrate
})

test('Rebalancing: the measured hold progress', async ({ page }) => {
  await signIn(page, 'rebalancing')
  const b = await panelOf(page)
  await expect(b).toHaveAttribute('data-state', 'Rebalancing')
  await expect(b.getByTestId('balance-state')).toHaveText('Balance · Rebalancing')
  await expect(b.getByTestId('balance-detail')).toHaveText('18.6 % · above 15 % for 2 of 5 min, as measured by Overvisor')
  await expect(b.getByTestId('balance-blockers')).toHaveCount(0)
  await expect(page.getByTestId('header-grade')).toHaveText('Balance · Rebalancing')
  await expect(page.getByTestId('topbar-grade')).toHaveText('Rebalancing')
})

test('Uneven: no balancer move after the hold, with Why (the movable-set limits per node) and Fix', async ({ page }) => {
  await signIn(page, 'uneven')
  const b = await panelOf(page)
  await expect(b).toHaveAttribute('data-state', 'Uneven')
  await expect(b.getByTestId('balance-state')).toHaveText('Balance · Uneven')
  await expect(b.getByTestId('balance-detail')).toHaveText('18.6 % · above 15 % for 9 min')
  const x = b.getByTestId('balance-blockers').locator('li[data-code=no_move]')
  await expect(x.getByTestId('blocker-why')).toHaveText('Why: 18.6 % has stayed above 15 % for 9 min and Proxmox started no move: no single move lowers it to 16.7 % or less (by the 10 % margin)')
  await expect(x.getByTestId('blocker-limits').locator('li')).toHaveText(['node1: not HA: render1 64 GiB, license1 6 GiB, ci1 2 GiB, media1 2 GiB', 'node5: auto-rebalance off: erp1 16 GiB'])
  await expect(x.getByTestId('blocker-fix')).toHaveText('Fix: Lower the margin (now 10 %) in Balancing settings (HA may pick a container, which restarts); Allow auto-rebalance on erp1; Add license1 to HA or move it by hand')
  await expect(b).not.toContainText(GONE)
})

test('Uneven: auto-rebalance off', async ({ page }) => {
  await signIn(page, 'uneven-off')
  const b = await panelOf(page)
  const x = b.getByTestId('balance-blockers').locator('li[data-code=off]')
  await expect(x.getByTestId('blocker-why')).toHaveText('Why: Automatic rebalancing is off')
  await expect(x.getByTestId('blocker-fix')).toHaveText('Fix: Turn it on in Balancing settings')
})

test('Unknown: says which read failed', async ({ page }) => {
  await signIn(page, 'unknown')
  const b = await panelOf(page)
  await expect(b).toHaveAttribute('data-state', 'Unknown')
  await expect(b.getByTestId('balance-state')).toHaveText('Balance · Unknown')
  await expect(b.getByTestId('balance-detail')).toHaveText('The HA manager reports no imbalance (no CRM master, or its status could not be read)')
  await expect(b.getByTestId('balance-imbalance')).toContainText('not reported')
})

test('db1 failover alerts: one line each in the cluster view (guest linked) and on the card; none in the Balance panel', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  const a = page.getByTestId('n1-alerts')
  await expect(a.locator('li')).toHaveText(['If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)'])
  await expect(page.getByTestId('balance-panel').getByTestId('n1-alerts')).toHaveCount(0)
  await a.getByRole('link', { name: 'shop1' }).click()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests\/218$/)
  await page.goto('/clusters')
  await expect(page.locator('[data-testid=cluster-card][data-cluster=acme-lab]').getByTestId('card-n1-alerts').locator('li'))
    .toHaveText(['If node2 fails: shop1 (tier 1, 72 GiB) has nowhere to restart (no room)'])
})

test('Balancing settings has no rating parameters', async ({ page }) => {
  await signIn(page)
  await page.goto('/c/acme-lab')
  await page.getByTestId('balance-settings-open').click()
  const p = page.getByTestId('balance-settings')
  await expect(p.getByTestId('crs-section')).toBeVisible()
  await expect(p.getByTestId('params-section')).toHaveCount(0)
  await expect(p).not.toContainText(/rating|\bscore\b|grade/i)
})

for (const scheme of ['light', 'dark']) {
  test(`screenshots ${scheme}`, async ({ page }) => {
    test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
    test.setTimeout(120_000)
    const OUT = 'docs/screenshots'
    await setTheme(page, scheme)
    for (const state of ['balanced', 'rebalancing', 'uneven', 'uneven-off', 'unknown']) {
      await signIn(page, state)
      const b = await panelOf(page)
      await page.mouse.move(0, 0)
      await b.screenshot({ path: `${OUT}/n101-balance-${state}-${scheme}.png` })
    }
    await signIn(page)
    await page.goto('/c/acme-lab')
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/n101-cluster-${scheme}.png` })
    await page.getByTestId('balance-settings-open').click()
    await expect(page.getByTestId('crs-section')).toBeVisible()
    await page.mouse.move(0, 0)
    await page.screenshot({ path: `${OUT}/n101-settings-${scheme}.png` })
  })
}
