// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01, independent review: the Firewall tab on the page of every example container (311 to 315), for a viewer and an admin, with
// and without the firewall flag on a NIC, and a refusal `not_managed` that comes only when something is asked.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const ADD = ['fw-add-rule', 'fw-edit-options', 'fw-add-alias', 'fw-add-ipset']
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
async function open(page, vmid, role, query = '') {
  await page.goto(`/__mock/session?role=${role}`)
  await page.request.get(`/__mock/firewall?guard=ok&vmid=${vmid}${query}`)
  await page.goto(`/c/acme-lab/guests/${vmid}/firewall`)
  await expect(page.getByTestId('fw-guest-status')).toBeVisible()
}

for (const vmid of [311, 312, 313, 314, 315]) {
  for (const role of ['viewer', 'admin']) {
    test(`container ${vmid}, ${role}: what is shown, and what can be pressed`, async ({ page }) => {
      const wrong = []
      page.on('pageerror', (e) => wrong.push(String(e)))
      await open(page, vmid, role)
      await expect(page.getByTestId('vm-tabs').getByRole('link', { name: 'Firewall' })).toHaveCount(1)
      await expect(page.getByTestId('vm-firewall')).toContainText('No NIC has the firewall flag') // none of the examples has it
      await expect(page.getByTestId('fw-nics')).toContainText('net0')
      await expect(page.getByTestId('fw-nics-hardware')).toHaveCount(0)
      const may = role === 'admin' && vmid !== 315
      await expect(page.getByTestId('fw-blocked')).toHaveCount(may ? 0 : 1)
      for (const id of ADD) {
        if (may) await expect(page.getByTestId(id)).not.toHaveAttribute('aria-disabled', 'true')
        else {
          await expect(page.getByTestId(id)).toHaveAttribute('aria-disabled', 'true')
          await page.getByTestId(id).focus()
          await page.keyboard.press('Enter')
          await page.getByTestId(id).click({ force: true })
          await expect(page.getByRole('dialog')).toHaveCount(0)
        }
      }
      await expect(page.getByTestId('vm-firewall')).not.toContainText(/\bVM\b|guest agent/i)
      expect(await writes(page)).toEqual([])
      expect(wrong).toEqual([])
    })
  }
}

test('a container whose NIC has the flag and one that has none beside it', async ({ page }) => {
  await open(page, 312, 'admin', '&nics=second')
  await expect(page.getByTestId('fw-nics')).toContainText('net1')
  await expect(page.getByTestId('vm-firewall')).not.toContainText('No NIC has the firewall flag')
})

test('a container that is not managed any more when the dialog asks: the reason, no button that writes, no write', async ({ page }) => {
  await open(page, 312, 'admin')
  const detail = 'Overvisor does not change container 312. The container is privileged.'
  await page.route('**/vms/node1/312/firewall/check', (r) => r.fulfill({ status: 409, contentType: 'application/json',
    body: JSON.stringify({ error: 'not_managed', detail, blocks: [{ code: 'privileged', key: 'unprivileged', text: 'The container is privileged.', pending: false }] }) }))
  await page.getByTestId('fw-add-rule').click()
  await expect(page.getByTestId('fw-refusal')).toContainText('Container not managed by Overvisor')
  await expect(page.getByTestId('fw-refusal-why')).toContainText('Overvisor does not change container 312.')
  await expect(page.getByTestId('fw-submit')).toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('fw-submit').click({ force: true })
  await expect(page.getByRole('dialog')).toBeVisible()
  expect(await writes(page)).toEqual([])
})

test('the write itself is refused with not_managed: not saved, and never "not known"', async ({ page }) => {
  await open(page, 312, 'admin')
  await page.route('**/vms/node1/312/firewall/rules', (r) => r.fulfill({ status: 409, contentType: 'application/json',
    body: JSON.stringify({ error: 'not_managed', detail: 'Overvisor cannot tell whether it may change container 312: its config could not be read.', blocks: [] }) }))
  await page.getByTestId('fw-add-rule').click()
  await expect(page.getByTestId('fw-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('fw-submit').click()
  await expect(page.getByTestId('fw-refusal')).toContainText('its config could not be read')
  await expect(page.getByTestId('fw-refusal')).toContainText('Container\'s config not read')
  await expect(page.getByTestId('fw-refusal')).toContainText('Try again in a moment')
  await expect(page.getByTestId('fw-refusal')).not.toContainText('not managed by Overvisor')
  await expect(page.getByTestId('fw-refusal')).not.toContainText('Not known')
  expect(await writes(page)).toEqual([])
})
