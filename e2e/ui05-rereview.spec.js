// SPDX-License-Identifier: AGPL-3.0-or-later
// UI-05 re-review: regression R1. Since the fix round, part() answers {"error": "Unreadable"}
// for any section whose Proxmox answer it cannot read (api/tests/test_ui05_rereview.py shows it for network, disks and
// updates). The Network section ignores an error and shows an empty interfaces table, as if the node had none; the
// Disks section gives a permission reason ("SMART needs Sys.Audit on /") for a parse failure.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1600, height: 1000 } })

const open = async (page, broken) => {
  await page.route('**/nodes/node1/detail', async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    for (const k of broken) body.data[k] = { error: 'Unreadable' }
    await route.fulfill({ response: res, json: body })
  })
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
  await expect(page.getByTestId('node-subscription').getByTestId('repo-row')).toHaveCount(7)
}

test('regression R1: an unreadable network answer says so in the Network section', async ({ page }) => {
  await open(page, ['network'])
  await expect(page.getByTestId('node-network')).toContainText('Not available (Unreadable)')
})

test('regression R1: an unreadable disks answer is not blamed on a missing permission', async ({ page }) => {
  await open(page, ['disks'])
  const sec = page.getByTestId('node-disks')
  await expect(sec).toContainText('Unreadable')
  await expect(sec).not.toContainText('Sys.Audit')
})

test('control: updates and repositories already say "Not available (Unreadable)"', async ({ page }) => {
  await page.route('**/nodes/node1/detail', async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    body.data.updates = { error: 'Unreadable' }
    body.data.repositories = { error: 'Unreadable' }
    await route.fulfill({ response: res, json: body })
  })
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/nodes/node1')
  await expect(page.getByTestId('node-updates')).toContainText('Not available (Unreadable)')
  await expect(page.getByTestId('node-subscription')).toContainText('Repositories not available (Unreadable)')
})
