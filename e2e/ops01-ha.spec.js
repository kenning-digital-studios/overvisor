// SPDX-License-Identifier: AGPL-3.0-or-later
// OPS-01: the task tray follows an HA power request through the HA manager. The mock (e2e/mock-api.mjs) plays the
// sequence for VM 231: hastart on node3 ends OK at once; HA's LRM then runs qmigrate
// node3→node5 (rebalance on start) and qmstart on node5, as root@pam. The toast must wait for all of it.
import { expect, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

// A result toast ("Start x: OK"); the "Started: …" notice when the request is accepted is not one.
const results = (page) => page.getByTestId('toast').filter({ hasText: /: (OK|Failed|Finished with warnings)/ })
const tasks = async (page) => (await (await page.request.get('/api/v1/tasks')).json()).data

test('HA start of VM 231: hastart on node3, qmigrate to node5, qmstart on node5, then one toast', async ({ page }) => {
  await page.goto('/__mock/session?role=admin&task_ms=3000')
  await page.request.get('/__mock/ha?vmid=231&state=stopped')
  await page.goto('/guests/231')
  await expect(page.getByTestId('vm-header')).toContainText('Stopped')
  await expect(page.getByTestId('vm-node')).toContainText('node3')

  await page.getByRole('button', { name: 'Start' }).click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect(page.getByTestId('task-running-count')).toHaveText('1')
  await page.getByTestId('task-tray').click()
  const mine = page.getByTestId('task-panel').locator('[data-testid=task-row][data-mine]').first()
  await expect(mine).toContainText('Start demo1')

  // Proxmox's hastart has ended OK, but the tray keeps following: "Waiting for HA", the LRM's migration first
  await expect(mine.getByTestId('task-result')).toHaveText('Waiting for HA', { timeout: 8_000 })
  await expect(mine.getByTestId('task-ha-note')).toContainText('qmigrate on node3 running', { timeout: 8_000 })
  let list = await tasks(page)
  expect(list.find((t) => t.type === 'hastart' && t.id === '231')).toMatchObject({ node: 'node3', status: 'OK', overvisor: true })
  await expect(results(page)).toHaveCount(0)

  // the node changes: "HA moved it to node5", while qmstart runs there
  await expect(mine.getByTestId('task-ha-note')).toContainText('HA moved it to node5', { timeout: 10_000 })
  await expect(mine.getByTestId('task-ha-note')).toContainText('qmstart on node5 running', { timeout: 8_000 })
  await expect(results(page)).toHaveCount(0)

  // only now the toast, with the move
  const toast = page.getByTestId('toast').filter({ hasText: 'Start demo1: OK' })
  await expect(toast).toBeVisible({ timeout: 10_000 })
  await expect(toast).toContainText('HA moved it to node5')
  list = await tasks(page)
  const qmstart = list.find((t) => t.type === 'qmstart' && t.id === '231' && t.node === 'node5')
  expect(qmstart).toMatchObject({ user: 'root@pam', status: 'OK' })
  const migrate = list.find((t) => t.type === 'qmigrate' && t.id === '231')
  expect(migrate).toMatchObject({ node: 'node3', user: 'root@pam', status: 'OK' })
  expect(migrate.starttime).toBeLessThanOrEqual(qmstart.starttime)
  await expect(results(page)).toHaveCount(1)
  await expect(mine.getByTestId('task-result')).toHaveText('OK')
  await expect(page.getByTestId('task-running-count')).toHaveCount(0)

  // the page follows the guest to its new node
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('vm-node')).toContainText('node5')
  await expect(page.getByTestId('vm-header')).toContainText('Running')

  // the log dialog says what HA did
  await page.getByTestId('task-tray').click()
  await mine.getByRole('button').click()
  await expect(page.getByTestId('ha-follow')).toContainText('HA moved it to node5')
})

test('HA shut down: hastop, then the LRM\'s qmshutdown; the toast waits for it', async ({ page }) => {
  await page.goto('/__mock/session?role=admin&task_ms=2500')
  await page.goto('/guests/266')
  await page.getByRole('button', { name: 'Shut down' }).click()
  await page.getByTestId('inline-confirm-submit').click()
  await page.getByTestId('task-tray').click()
  const mine = page.getByTestId('task-panel').locator('[data-testid=task-row][data-mine]').first()
  await expect(mine.getByTestId('task-ha-note')).toContainText('qmshutdown on node4 running', { timeout: 8_000 })
  await expect(results(page)).toHaveCount(0)
  const toast = page.getByTestId('toast').filter({ hasText: 'Shut down queue2: OK' })
  await expect(toast).toBeVisible({ timeout: 10_000 })
  await expect(toast).not.toContainText('moved')
  const sd = (await tasks(page)).find((t) => t.type === 'qmshutdown' && t.id === '266')
  expect(sd).toMatchObject({ user: 'root@pam', status: 'OK', node: 'node4' })
})
