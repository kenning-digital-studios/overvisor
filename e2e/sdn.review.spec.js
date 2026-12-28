// SPDX-License-Identifier: AGPL-3.0-or-later
// SDN-01 phase 1: independent review. The findings that the page shows, with their numbers; each test failed until its finding was repaired.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const URL_ = '/c/acme-lab/network/sdn'
const row = (page, kind, name) => page.locator(`[data-testid=sdn-${kind}][data-name="${name}"]`)
const panel = (page) => page.getByTestId('sdn-panel')
const dryRun = async (page, node) => {
  await page.getByTestId('sdn-dry-run').click()
  await panel(page).getByRole('button', { name: node }).click()
  await expect(panel(page).getByTestId('sdn-dry')).toBeVisible()
}

test.use({ viewport: { width: 1440, height: 1000 } })

test.describe('acme-lab, the example data', () => {
  // node3 has a staged change of its own network, which an apply takes along and the dry run does not have
  test('F3: the dry run of a node says that its staged network goes with it', async ({ page }) => {
    await page.goto(URL_)
    await dryRun(page, 'node3')
    await expect(panel(page).locator('a[href$="/network/nodes?node=node3"]')).toHaveCount(1, { timeout: 2000 })
  })

  test('F4: the line that says what is applied with it names the node of which that is not known', async ({ page }) => {
    await page.goto(URL_)
    await expect(page.getByTestId('sdn-staged-nodes')).toContainText('node3')
    await expect(page.getByTestId('sdn-waiting')).toContainText('node5', { timeout: 2000 })
  })

  test('F1: the type of a zone that is only staged says so, like its other settings', async ({ page }) => {
    await page.goto(URL_)
    await expect(row(page, 'zone', 'tunnel').locator('[data-cell=Nodes] [data-side=staged]')).toHaveCount(1)
    await expect(row(page, 'zone', 'tunnel').locator('[data-cell=Type]')).toContainText('staged', { timeout: 2000 })
  })
})

test.describe('the pve build', () => {
  test.use({ baseURL: LIVE })
  const start = async (page, name) => {
    await page.goto('/__mock/session?role=viewer')
    await page.goto('/__mock/clusters?set=two')
    await page.goto(`/__mock/sdn?case=${encodeURIComponent(name)}`)
    await expect(page.locator('body')).toContainText('"case"')
  }

  test('F3: "Nothing changes" is not said of a node whose staged network would be applied', async ({ page }) => {
    await start(page, 'subnets of every state')
    await page.route((u) => u.pathname === '/api/v1/clusters/lab2/network/sdn', async (r) => {
      const got = await r.fetch()
      const body = await got.json()
      await r.fulfill({ response: got, json: { ...body, data: { ...body.data, staged_nodes: ['lab-a'] } } })
    })
    await page.goto('/c/lab2/network/sdn')
    await expect(page.getByTestId('sdn-staged-nodes')).toContainText('lab-a')
    await dryRun(page, 'lab-a')
    expect(await panel(page).getByTestId('sdn-dry-interfaces').innerText()).not.toContain('Nothing changes on lab-a')
  })

  test('F6: a setting that Overvisor does not know and that will be taken away is not shown as if it stayed', async ({ page }) => {
    await start(page, 'every setting is taken away')
    await page.goto('/c/lab2/network/sdn')
    await row(page, 'zone', 'office').getByTestId('sdn-open-zone').click()
    const other = panel(page).locator('[data-field=other]')
    await expect(other.locator('[data-side=now]')).toHaveText('vxlan-port')
    expect(await other.locator('[data-side=staged]').innerText()).not.toBe('staged: vxlan-port')
  })
})
