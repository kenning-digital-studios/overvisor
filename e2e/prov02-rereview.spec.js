// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-02 re-review: the inline note for review L6 (virtio-win with node Auto and no install ISO). The e2e mock has
// virtio-win-0.1.285.iso on every node's `local`; here the other nodes' copies are hidden (page.route) so it is
// only on node4's node-local storage: the drivers CD pins the VM to node4 and the form must say so inline. The pve build against e2e/mock-api.mjs + e2e/mock-prov.mjs.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

test('L6: Windows, node Auto, no install ISO: the node-local drivers ISO pins the VM, said inline', async ({ page }) => {
  await page.goto('/__mock/session?role=admin&task_ms=400')
  await page.route(/\/nodes\/node[1235]\/storage\/local\/isos/, async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    body.data = (body.data ?? []).filter((i) => !/virtio-win/.test(i.volid))
    await route.fulfill({ response: res, json: body })
  })
  await page.goto('/new/template')
  await page.getByTestId('vm-name').fill('win-noiso')
  await page.getByTestId('vm-ostype').selectOption('win11')
  await expect(page.getByTestId('vm-virtio-on')).toBeChecked()
  await expect(page.getByTestId('vm-virtio-iso')).toHaveValue('local:iso/virtio-win-0.1.285.iso')
  const pin = page.getByTestId('vm-virtio-pin')
  await expect(pin).toBeVisible()
  await expect(pin).toHaveText('This drivers ISO is only on node4 (a node-local storage): the VM will be placed on node4. Put a virtio-win ISO on a shared ISO storage to keep Auto free.')
  // (The route changes only what the browser sees; the mock's plan still has the copy on every node, so placement
  // is not asserted here. The API's own placement for a node-local CD is covered by pytest.)
  // Unticking the drivers CD removes the note.
  await page.getByTestId('vm-virtio-on').uncheck()
  await expect(pin).toHaveCount(0)
})
