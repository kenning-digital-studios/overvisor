// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 on the container page of LXC-01: the example cluster's own containers (311 to 315), not a VM that says it is one. The Firewall tab
// is there for everybody, an admin can change a managed container's firewall, and one that Overvisor does not manage is read only.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const url = (vmid) => `/c/acme-lab/guests/${vmid}/firewall`
async function open(page, vmid, role) {
  await page.goto(`/__mock/session?role=${role}`)
  await page.request.get(`/__mock/firewall?guard=ok&vmid=${vmid}`)
  await page.goto(url(vmid))
  await expect(page.getByTestId('fw-guest-status')).toBeVisible()
}

test('the tab stands between Backups and Activity, beside Resources', async ({ page }) => {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/c/acme-lab/guests/312')
  await expect(page.getByTestId('vm-tabs').getByRole('link')).toHaveText([/Overview/, /Resources/, /Snapshots/, /Backups/, /Firewall/, /Activity/])
  await page.getByTestId('vm-tabs').getByRole('link', { name: 'Firewall' }).click()
  await expect(page).toHaveURL(/\/guests\/312\/firewall$/)
  await expect(page.getByTestId('fw-nics')).toContainText('net0')
  await expect(page.getByTestId('fw-nics-hardware')).toHaveCount(0) // a container has no Hardware tab
})

test('a viewer sees it and changes nothing', async ({ page }) => {
  await open(page, 312, 'viewer')
  await expect(page.getByTestId('fw-blocked')).toContainText('Read only')
  for (const id of ['fw-add-rule', 'fw-edit-options', 'fw-add-alias', 'fw-add-ipset']) await expect(page.getByTestId(id)).toHaveAttribute('aria-disabled', 'true')
  expect(await writes(page)).toEqual([])
})

test('an admin adds a rule to a managed container', async ({ page }) => {
  await open(page, 312, 'admin')
  await expect(page.getByTestId('fw-blocked')).toHaveCount(0)
  await page.getByTestId('fw-add-rule').click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await expect(page.getByTestId('fw-submit')).not.toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('fw-submit').click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Rule 0: actions' })).toBeVisible()
  const sent = await writes(page)
  expect(sent.map((w) => [w.method, w.path])).toEqual([['POST', '/vms/node1/312/firewall/rules']])
})

test('a container that Overvisor does not manage is read only for an admin too, with the reason its page has', async ({ page }) => {
  await open(page, 315, 'admin')
  const reason = await page.getByTestId('ct-blocks').getByRole('listitem').first().innerText()
  await expect(page.getByTestId('fw-blocked')).toContainText('Overvisor does not change container 315.')
  await expect(page.getByTestId('fw-blocked')).toContainText(reason)
  for (const id of ['fw-add-rule', 'fw-edit-options', 'fw-add-alias', 'fw-add-ipset']) await expect(page.getByTestId(id)).toHaveAttribute('aria-disabled', 'true')
  const r = await page.request.post('/api/v1/vms/node1/315/firewall/rules', { headers: { 'X-Overvisor-Intent': '1' }, data: { digest: null, rule: { type: 'in', action: 'ACCEPT', enable: true } } })
  expect([r.status(), (await r.json()).error]).toEqual([409, 'not_managed'])
  expect(await writes(page)).toEqual([])
})

// FW-01: a container needs no guest agent to be asked, so addresses that could not be read refuse it whatever clusters.json states
for (const stated of ['none', 'outside', '252']) test(`its addresses could not be read, console_guest ${stated}: read only, and no word of a guest agent`, async ({ page }) => {
  await page.goto('/__mock/session?role=admin')
  await page.request.get(`/__mock/firewall?guard=ok&vmid=312&case=agent&console_guest=${stated}`)
  await page.goto(url(312))
  const said = page.getByTestId('fw-blocked')
  await expect(said).toContainText('Overvisor cannot tell whether it runs on this container. Its addresses could not be read: read error.')
  await expect(said).toContainText('Try again in a moment, or change this guest\'s firewall in Proxmox.')
  await expect(said).not.toContainText(/guest agent|console_guest/)
  for (const id of ['fw-add-rule', 'fw-edit-options', 'fw-add-alias', 'fw-add-ipset']) await expect(page.getByTestId(id)).toHaveAttribute('aria-disabled', 'true')
  expect(await writes(page)).toEqual([])
})
