// SPDX-License-Identifier: AGPL-3.0-or-later
// NET-01: the firewall's check uses the same watcher (src/lib/fwwatch.js) as the apply of a node's network, and two faults of that one
// were here too: the check before a change whose answer was lost read like the result of this one, and the steps after a failed way back were gone after a reload.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const NET = '/c/acme-lab/network'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const head = (page) => page.getByTestId('fw-watch-head')
const steps = (page) => page.getByTestId('fw-watch-steps')
async function start(page, more) {
  await page.goto('/__mock/session?role=admin')
  await hook(page, 'lab=shared&guard=ok')
  for (const q of more) await hook(page, q)
  await page.goto(NET)
  await expect(page.getByTestId('fw-tab')).toBeVisible()
  await expect(page.getByTestId('fw-doors-pending')).toHaveCount(0)
}
/** A new rule whose request never reaches the API. */
async function addLost(page) {
  await page.route(/\/firewall\/rules$/, (r) => (r.request().method() === 'POST' ? r.abort() : r.fallback()))
  await page.getByTestId('fw-add-cluster-rule').click()
  await page.getByTestId('fw-f-comment').fill('Lab')
  await expect(page.getByTestId('fw-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('fw-submit').click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Not known')
  await page.getByTestId('fw-cancel').click()
}

for (const [state, word] of [['passed', 'Last change checked'], ['undone', 'Change taken back']]) {
  test(`1: the answer to a change is lost: the check of the change before it (${state}) is not shown as its result`, async ({ page }) => {
    await start(page, [`watch=${state}`])
    await expect(head(page)).toContainText(word)
    await expect(head(page)).toContainText('a new rule 0 of the cluster') // the same words as for the next one
    await addLost(page)
    await page.waitForTimeout(2500) // the watch has answered since
    await expect(head(page)).toContainText('Not known whether the last change was saved', { timeout: 1000 })
    await expect(head(page)).not.toContainText(word)
    await page.reload()
    await expect(head(page)).toContainText('Not known whether the last change was saved')
    expect(await writes(page)).toEqual([])
    await hook(page, 'watch=none')
    await hook(page, 'watch=running') // the API has begun it after all
    await expect(head(page)).toContainText('Checking the last change', { timeout: 6000 })
  })
}

test('1: a change whose answer was lost is waited for: when nothing answers a little later, the steps are there', async ({ page }) => {
  await start(page, [])
  await addLost(page)
  await page.waitForTimeout(2500)
  await page.route('**/api/**', (r) => r.abort())
  await expect(head(page)).toContainText('Overvisor does not answer', { timeout: 15_000 })
  await expect(steps(page).locator('li')).not.toHaveCount(0)
})

// found by a later independent review, as its number 5
test('5: the change before was not taken back, and the answer of the next one is lost: the steps for the consoles stay in sight', async ({ page }) => {
  await start(page, ['watch=undo_failed'])
  await expect(steps(page).locator('li')).toHaveCount(4)
  await addLost(page)
  await expect(head(page)).toContainText('Not known whether the last change was saved')
  await expect(head(page)).toContainText('The steps are those of the change before it')
  await expect(steps(page).locator('li')).toHaveCount(4)
})

for (const state of ['undo_failed', 'changed']) {
  test(`3: the change was not taken back (${state}): the steps are still there when the page is loaded again and nothing answers, until the note is closed`, async ({ page }) => {
    await start(page, [`watch=${state}`])
    await expect(steps(page).locator('li')).toHaveCount(4)
    await page.route('**/api/**/firewall/watch', (r) => r.abort())
    await page.route('**/api/v1/firewall/watch', (r) => r.abort())
    await page.reload()
    await expect(steps(page).locator('li')).toHaveCount(4, { timeout: 8000 })
    await expect(head(page)).toContainText('Change not taken back')
    await page.getByTestId('fw-watch-close').click()
    await expect(steps(page)).toHaveCount(0)
    await page.reload()
    await expect(page.getByTestId('fw-tab')).toBeVisible()
    await page.waitForTimeout(5000) // two answers that did not come
    await expect(steps(page)).toHaveCount(0)
  })
}
