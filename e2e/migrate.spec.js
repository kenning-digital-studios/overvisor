// SPDX-License-Identifier: AGPL-3.0-or-later
// The migrate dialog (ACT-01): the pve build against the mock API, signed in as an admin (a session of its own, so
// these run alongside the other specs). Choosing a target runs Proxmox's precondition check through the API; the
// button is enabled only once it has passed. The fixture build opens the dialog too, with its button disabled.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ viewport: { width: 1440, height: 1000 }, baseURL: LIVE })
test.beforeEach(async ({ page }) => { await page.goto('/__mock/session?role=admin&task_ms=1500') })

test('affinity warning names the apart rule when the partner is on the target', async ({ page }) => {
  // web1 (vm 251) runs on node1; its partner web2 (vm 252) runs on node5.
  await page.goto('/guests/251')
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByTestId('target-node5')).toContainText('Breaks web-apart')
  await expect(dialog.getByTestId('target-node2')).not.toContainText('Breaks')
  await dialog.getByTestId('target-node5').click()
  const warn = dialog.getByTestId('placement-warning')
  await expect(warn).toContainText('web-apart')
  await expect(warn).toContainText('vm:252 (web2) already runs on node5')
  // Migrating anyway takes an explicit acknowledgement (and Proxmox's check passing).
  await expect(dialog.getByTestId('migrate-check')).toHaveAttribute('data-state', 'done')
  await expect(dialog.getByTestId('migrate-submit')).toBeDisabled()
  await dialog.getByTestId('ack-violation').check()
  await expect(dialog.getByTestId('migrate-submit')).toBeEnabled()
  await dialog.getByTestId('target-node2').click()
  await expect(dialog.getByTestId('placement-warning')).toHaveCount(0)
})

test('node-affinity rule excluding the target is named', async ({ page }) => {
  await page.goto('/guests/210') // erp1 on node5
  await page.getByRole('button', { name: 'Migrate' }).click()
  await page.getByRole('dialog').getByTestId('target-node2').click()
  await expect(page.getByTestId('placement-warning')).toContainText('erp1-nodes')
  await expect(page.getByTestId('placement-warning')).toContainText('allowed: node3, node4, node5')
})

test('VM 290 (render1) cannot be migrated and says why', async ({ page }) => {
  await page.goto('/guests/290')
  const migrate = page.getByRole('button', { name: 'Migrate' })
  await expect(migrate).toHaveAttribute('aria-disabled', 'true')
  await migrate.click({ force: true }) // a real click; Playwright would otherwise wait for it to be enabled
  await page.waitForTimeout(200)
  await expect(page.getByRole('dialog')).toHaveCount(0)
  // UI-03: the reason is visible under the action bar (no hover needed) and is the button's description
  await expect(page.getByTestId('vm-actions-why')).toContainText("Migrate: Bound to this host's GPU (node1): hostpci0 0000:41:00")
  await expect(migrate).toHaveAccessibleDescription(/Bound to this host's GPU \(node1\): hostpci0 0000:41:00/)
})

test('migrate: the check passes, the task runs in the tray, and the VM moves', async ({ page }) => {
  await page.goto('/guests/218')
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  // Same-cluster targets: the other nodes with CPU and RAM bars.
  for (const n of ['node1', 'node3', 'node4', 'node5']) {
    await expect(dialog.getByTestId(`target-${n}`).getByRole('meter')).toHaveCount(2)
  }
  await expect(dialog.getByTestId('target-node2')).toHaveCount(0)
  // Shared disks stay put.
  await expect(dialog.getByTestId('disk-scsi0')).toContainText('Stays on san-vm (shared)')
  await expect(dialog.getByTestId('online-toggle')).toHaveAttribute('aria-checked', 'true')
  await expect(dialog.getByTestId('migrate-submit')).toBeDisabled()
  await dialog.getByTestId('target-node4').click()
  await expect(dialog.getByTestId('migrate-check')).toContainText("Proxmox's check passed")
  await expect(dialog.getByTestId('migrate-submit')).toHaveText('Migrate to node4')
  await dialog.getByTestId('migrate-submit').click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByTestId('task-running-count')).toHaveText('1')
  await expect(page.getByTestId('toast').filter({ hasText: 'Migrate shop1 to node4: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('vm-node')).toContainText('node4')
  const writes = await (await page.request.get('/__mock/writes')).json()
  expect(writes).toEqual([{ method: 'POST', path: '/vms/node2/218/migrate', body: { target: 'node4', online: true } }])
  const calls = await (await page.request.get('/__mock/calls')).json()
  expect(calls.some((c) => c.method === 'GET' && c.path === '/api/v1/clusters/acme-lab/vms/node2/218/migrate?target=node4')).toBe(true)
})

test('a viewer can open the dialog to plan, but not migrate', async ({ page }) => {
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/guests/218')
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByTestId('target-node4').click()
  await expect(dialog.getByTestId('migrate-gate')).toHaveText('Needs overvisor-admins')
  await expect(dialog.getByTestId('migrate-check')).toHaveCount(0)
  await expect(dialog.getByTestId('migrate-submit')).toBeDisabled()
})

test('remote section explains PDM remotes; local disks need a target storage', async ({ page }) => {
  await page.goto('/guests/291') // license1
  await page.getByRole('button', { name: 'Migrate' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('tab', { name: /Another cluster/ }).click()
  await expect(dialog.getByTestId('remote-empty')).toContainText('Remotes registered in Proxmox Datacenter Manager appear here')
  await expect(dialog.getByTestId('remote-empty')).toContainText('network-bridge mapping')
  await expect(dialog.getByTestId('migrate-submit')).toBeDisabled()
})
