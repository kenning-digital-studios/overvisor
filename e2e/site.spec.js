// SPDX-License-Identifier: AGPL-3.0-or-later
// GEN-01: the deployment's policy reaches the browser: the source link (AGPL-3.0 section 13), the name, the time zone,
// and an API that does not answer /site.
import { expect, test } from './helpers.js'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE })
// A mock session of its own: e2e/live.spec.js changes the default one (unreachable, slow, …) at the same time.
test.beforeEach(async ({ page }) => { await page.goto('/__mock/session?role=viewer') })

test('the footer links to the source of the running version, for everyone', async ({ page }) => {
  await page.goto('/')
  const link = page.getByTestId('source-link')
  await expect(link).toHaveAttribute('href', 'https://github.com/kenning-digital-studios/overvisor/tree/0123456789abcdef0123456789abcdef01234567')
  await expect(link).toHaveText('Source code (AGPL-3.0-or-later)')
})

test('name, tag meaning and time zone are the site\'s', async ({ page }) => {
  await page.route('**/api/v1/site', async (route) => {
    const res = await route.fetch()
    await route.fulfill({ json: { ...(await res.json()), name: 'Acme VMs', timezone: 'Asia/Tokyo' } })
  })
  await page.goto('/guests')
  await expect(page.getByTestId('build-version')).toContainText('Acme VMs 20')
  await expect(page).toHaveTitle('Acme VMs')
  // the pill is mounted again when its state changes, which would drop the focus
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  await page.getByTestId('live-status').focus()
  await expect(page.getByRole('tooltip')).toContainText('GMT+9')
})

test('/site fails: the app still opens, in UTC and without a source link', async ({ page }) => {
  await page.route('**/api/v1/site', (route) => route.fulfill({ status: 503, json: { error: 'x' } }))
  await page.goto('/guests')
  await expect(page.getByTestId('main')).toBeVisible()
  await expect(page).toHaveURL(/\/c\/acme-lab\/guests/)
  await expect(page.getByTestId('source-link')).toHaveCount(0)
  // the pill is mounted again when its state changes, which would drop the focus
  await expect(page.getByTestId('live-status')).toHaveAttribute('data-state', 'live')
  await page.getByTestId('live-status').focus()
  await expect(page.getByRole('tooltip')).toContainText('UTC')
})

// main.jsx renders after 2 s without /site, and once more when it comes
const late = async (page) => {
  let answer
  const held = new Promise((r) => { answer = r })
  await page.route('**/api/v1/site', async (route) => {
    const res = await route.fetch()
    await held
    await route.fulfill({ json: { ...(await res.json()), name: 'Acme VMs' } })
  })
  return answer
}

test('/site comes late: the page has its policy then', async ({ page }) => {
  const answer = await late(page)
  await page.goto('/guests')
  await expect(page.getByTestId('build-version')).toContainText('Overvisor 20', { timeout: 15_000 })
  answer()
  await expect(page.getByTestId('build-version')).toContainText('Acme VMs 20')
})

test('/site comes late, and somebody has begun to type: the form stays, and the policy comes when it is closed', async ({ page }) => {
  await page.goto('/__mock/session?role=admin')
  const answer = await late(page)
  await page.goto('/guests/312?panel=snapshot')
  const name = page.getByTestId('snapshot-name')
  await name.fill('pre-up', { timeout: 15_000 })
  await name.evaluate((el) => { el.dataset.same = 'yes' }) // the same field, not one that looks like it
  answer()
  await expect(page).toHaveTitle(/Acme VMs/)
  await page.waitForTimeout(1200) // longer than the page waits between two looks
  await expect(name).toHaveValue('pre-up')
  await expect(name).toHaveAttribute('data-same', 'yes')
  await page.getByTestId('panel-close').click()
  await page.getByTestId('panel-discard-yes').click()
  await expect(page.getByTestId('build-version')).toContainText('Acme VMs 20')
})
